// SPDX-License-Identifier: Apache-2.0
//! MCP stdio shim: `bbox mcp-shim -- <command> [args...]`.
//!
//! Intercepts newline-delimited JSON-RPC `tools/call` and `resources/read`
//! messages on stdin, enforces the policy firewall / loop breaker / human
//! approval gate, logs every call to the SQLite ledger and forwards allowed
//! calls to the wrapped MCP server. Our stdout carries ONLY JSON-RPC lines;
//! diagnostics go to stderr or SQLite.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use bbox_core::{gen_id, now_ms, Approval, ApprovalKind, Ledger, NewEvent, PolicyAction};
use bbox_policy::{ApprovalDecision, ApprovalManager, PolicyConfig, PolicyEngine};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{broadcast, Mutex};

use crate::cloud;
use crate::error::ProxyError;

/// JSON-RPC error code: blocked by a policy rule.
pub const ERR_POLICY_BLOCK: i64 = -32001;
/// JSON-RPC error code: human approval denied, timed out or not granted.
pub const ERR_APPROVAL_DENIED: i64 = -32002;
/// JSON-RPC error code: loop breaker / circuit breaker tripped.
pub const ERR_LOOP_DETECTED: i64 = -32003;
/// JSON-RPC error code: session halted by an operator (Deny & Halt).
pub const ERR_SESSION_HALTED: i64 = -32004;

/// Options for [`run_mcp_shim`].
#[derive(Debug, Clone)]
pub struct McpShimOptions {
    /// Command and arguments of the wrapped MCP server (e.g. `["npx","server"]`).
    pub command: Vec<String>,
    /// Resolved policy; when `None`, `BBOX_POLICY_FILE` or the `balanced` preset is used.
    pub policy_config: Option<PolicyConfig>,
    /// Optional override for `budget.max_session_usd`.
    pub budget_override: Option<f64>,
    /// Optional override for the approval timeout.
    pub approval_timeout: Option<Duration>,
}

/// Build a JSON-RPC 2.0 error response object.
pub fn jsonrpc_error(id: &Value, code: i64, message: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.clone(),
        "error": {
            "code": code,
            "message": message,
            "data": data
        }
    })
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

/// Serialize tool arguments after DLP redaction (never store raw secrets).
/// Returns the redacted JSON value plus a bounded compact string for previews.
///
/// Persistence is always redacted regardless of the configured DLP mode:
/// the ledger invariant forbids storing raw secrets, including in `observe`
/// mode where egress redaction is intentionally disabled.
fn safe_args(engine: &PolicyEngine, args: &Value) -> (Value, String) {
    let raw = serde_json::to_string(args).unwrap_or_else(|_| "null".to_string());
    let (safe_text, _) = engine.redact_text_forced(&raw, true);
    let bounded = truncate_chars(&safe_text.replace('\n', " "), 4000);
    let value = serde_json::from_str::<Value>(&safe_text)
        .unwrap_or_else(|_| Value::String(bounded.clone()));
    (value, bounded)
}

async fn write_stdout_line(
    stdout: &Arc<Mutex<tokio::io::Stdout>>,
    line: &str,
) -> std::io::Result<()> {
    let mut guard = stdout.lock().await;
    guard.write_all(line.as_bytes()).await?;
    guard.write_all(b"\n").await?;
    guard.flush().await
}

async fn write_child_line(stdin: &Arc<Mutex<ChildStdin>>, line: &str) -> Result<(), ProxyError> {
    let mut guard = stdin.lock().await;
    guard.write_all(line.as_bytes()).await?;
    guard.write_all(b"\n").await?;
    guard.flush().await?;
    Ok(())
}

enum WaitOutcome {
    Response(Value),
    Timeout,
    Closed,
}

async fn wait_for_response(
    rx: &mut broadcast::Receiver<Value>,
    id: &Value,
    timeout: Duration,
) -> WaitOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return WaitOutcome::Timeout;
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(value)) => {
                let is_response = value.get("result").is_some() || value.get("error").is_some();
                if value.get("id") == Some(id) && is_response {
                    return WaitOutcome::Response(value);
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(broadcast::error::RecvError::Closed)) => return WaitOutcome::Closed,
            Err(_) => return WaitOutcome::Timeout,
        }
    }
}

fn approval_response(approval: &Approval) -> Option<Value> {
    approval.response_json.as_deref().and_then(|raw| {
        // A response is advisory, but malformed persisted data must not crash
        // the waiting gate or turn into an approved action.
        serde_json::from_str::<Value>(raw)
            .ok()
            .filter(|value| value.is_object())
    })
}

fn typed_gate_response_for(id: &Value, approval: &Approval) -> Value {
    let approved = matches!(
        approval.decision.as_deref(),
        Some("allow_once" | "allow_session")
    ) && approval.status == "approved"
        && approval.decided_by.as_deref() != Some("timeout-fail-open")
        && approval.decided_by.as_deref() != Some("timeout");
    typed_gate_response(id, approval, approved)
}

/// Build the terminal response for a typed plan/question gate. Typed gates are
/// answered by the human and are never forwarded to the MCP tool server.
fn typed_gate_response(id: &Value, approval: &Approval, approved: bool) -> Value {
    let response = approval_response(approval);
    let response_text = response
        .as_ref()
        .and_then(|value| serde_json::to_string_pretty(value).ok())
        .unwrap_or_else(|| "{}".to_string());
    let text = match (approval.kind, approved) {
        (ApprovalKind::Plan, true) => format!("Plan approved by human.\n{response_text}"),
        (ApprovalKind::Plan, false) => format!("Plan rejected by human.\n{response_text}"),
        (ApprovalKind::Question, true) => {
            format!("Human answered the questions.\n{response_text}")
        }
        (ApprovalKind::Question, false) => {
            format!("Human declined the questions.\n{response_text}")
        }
        (ApprovalKind::Tool, _) => response_text,
    };
    let structured = json!({
        "approval_id": approval.id,
        "kind": approval.kind.as_str(),
        "status": approval.status,
        "decision": approval.decision,
        "response": response,
    });
    if approved {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": text }],
                "structuredContent": structured,
                "isError": false,
            }
        })
    } else {
        jsonrpc_error(
            id,
            ERR_APPROVAL_DENIED,
            "BLACKBOX_APPROVAL_DENIED",
            structured,
        )
    }
}

struct ShimContext {
    ledger: Arc<Ledger>,
    engine: Arc<PolicyEngine>,
    approvals: Arc<ApprovalManager>,
    session_id: String,
    stdout: Arc<Mutex<tokio::io::Stdout>>,
    child_stdin: Arc<Mutex<ChildStdin>>,
    cloud: Option<cloud::CloudConfig>,
    allow_session: HashSet<String>,
}

impl ShimContext {
    async fn write_stdout(&self, value: &Value) -> Result<(), ProxyError> {
        let line = serde_json::to_string(value)?;
        write_stdout_line(&self.stdout, &line).await?;
        Ok(())
    }

    fn log_event(&self, event: NewEvent) {
        if let Err(e) = self.ledger.append_event(event) {
            eprintln!("[BLACKBOX] failed to write ledger event: {e}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_tool_call(
        &mut self,
        value: &Value,
        id: &Value,
        method: &str,
        resp_rx: &mut broadcast::Receiver<Value>,
    ) -> Result<(), ProxyError> {
        let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
        let (tool_name, arguments, synthetic_path) = if method == "tools/call" {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            (name, args, false)
        } else {
            let mut args = params.clone();
            let mut synthetic = false;
            if let Some(uri) = params.get("uri").and_then(Value::as_str) {
                if let Some(obj) = args.as_object_mut() {
                    if !obj.contains_key("path") {
                        obj.insert("path".to_string(), json!(uri));
                        synthetic = true;
                    }
                }
            }
            ("resources/read".to_string(), args, synthetic)
        };

        let (safe_args_value, safe_args_text) = safe_args(&self.engine, &arguments);

        // A prior Deny & Halt is terminal for this session: refuse to forward
        // any further tool/resource calls, mirroring the LLM proxy behavior.
        if self
            .ledger
            .session_halted(&self.session_id)
            .unwrap_or(false)
        {
            self.log_event(
                NewEvent::new(self.session_id.as_str(), "tool_call")
                    .tool_name(tool_name.clone())
                    .decision("block")
                    .payload(json!({
                        "reason": "session_halted",
                        "tool": tool_name,
                        "arguments": safe_args_value,
                        "outcome": "blocked",
                        "error_code": "BLACKBOX_SESSION_HALTED"
                    })),
            );
            let err = jsonrpc_error(
                id,
                ERR_SESSION_HALTED,
                "BLACKBOX_SESSION_HALTED",
                json!({
                    "reason": "Session was halted by an operator (Deny & Halt). Start a new session to continue.",
                    "tool": tool_name,
                    "session_id": self.session_id
                }),
            );
            self.write_stdout(&err).await?;
            return Ok(());
        }

        // (a) Loop breaker: identical repeated calls / sticky tripped state.
        let loop_status = self
            .engine
            .check_tool_loop(&tool_name, &arguments, now_ms());
        if loop_status.tripped {
            let reason = loop_status
                .reason
                .clone()
                .unwrap_or_else(|| "loop_detected".to_string());
            self.log_event(
                NewEvent::new(self.session_id.as_str(), "tool_call")
                    .tool_name(tool_name.clone())
                    .decision("block")
                    .payload(json!({
                        "rule": Value::Null,
                        "reason": reason,
                        "tool": tool_name,
                        "arguments": safe_args_value,
                        "outcome": "blocked",
                        "error_code": "BLACKBOX_LOOP_DETECTED",
                        "identical_count": loop_status.identical_count,
                        "consecutive_errors": loop_status.consecutive_errors
                    })),
            );
            let err = jsonrpc_error(
                id,
                ERR_LOOP_DETECTED,
                "BLACKBOX_LOOP_DETECTED",
                json!({
                    "reason": reason,
                    "identical_count": loop_status.identical_count,
                    "consecutive_errors": loop_status.consecutive_errors,
                    "session_id": self.session_id
                }),
            );
            self.write_stdout(&err).await?;
            return Ok(());
        }

        // (b) Policy firewall.
        let rule = self.engine.evaluate_tool_call(&tool_name, &arguments);
        let rule_name = rule.rule_name.clone();

        if rule.action == PolicyAction::Block {
            self.log_event(
                NewEvent::new(self.session_id.as_str(), "tool_call")
                    .tool_name(tool_name.clone())
                    .decision("block")
                    .payload(json!({
                        "rule": rule_name,
                        "reason": rule.reason,
                        "tool": tool_name,
                        "arguments": safe_args_value,
                        "outcome": "blocked",
                        "error_code": "BLACKBOX_POLICY_BLOCK"
                    })),
            );
            let err = jsonrpc_error(
                id,
                ERR_POLICY_BLOCK,
                "BLACKBOX_POLICY_BLOCK",
                json!({
                    "rule": rule_name,
                    "reason": rule.reason,
                    "tool": tool_name,
                    "session_id": self.session_id
                }),
            );
            self.write_stdout(&err).await?;
            return Ok(());
        }

        // (c2) Human approval gate.
        let mut approval_id: Option<String> = None;
        if rule.action == PolicyAction::AskHuman {
            let key = rule_name.clone().unwrap_or_else(|| tool_name.clone());
            if !self.allow_session.contains(&key) {
                let summary = match rule.approval_kind {
                    ApprovalKind::Plan => "Review the proposed plan".to_string(),
                    ApprovalKind::Question => "Answer the agent's questions".to_string(),
                    ApprovalKind::Tool => {
                        format!("{tool_name} {}", truncate_chars(&safe_args_text, 180))
                    }
                };
                // Typed gates need their structured questions/plan, not the
                // display-truncated tool summary. Keep the redacted JSON value
                // intact so the browser can actually render the requested
                // answers. The UI/API still enforce the response limit.
                let typed_payload = if rule.approval_kind == ApprovalKind::Tool {
                    safe_args_text.clone()
                } else {
                    serde_json::to_string(&safe_args_value)
                        .unwrap_or_else(|_| safe_args_text.clone())
                };
                let approval = self.approvals.request_typed(
                    &self.session_id,
                    rule.approval_kind,
                    &tool_name,
                    &summary,
                    &rule.reason,
                    &typed_payload,
                    rule_name.as_deref(),
                    None,
                )?;
                approval_id = Some(approval.id.clone());
                eprintln!(
                    "[BLACKBOX] approval required id={} rule={} tool={} reason={} — approve in the Web UI/API or run: bbox approve {} --allow-once|--allow-session|--deny",
                    approval.id, key, tool_name, rule.reason, approval.id
                );
                if let Some(cfg) = self.cloud.clone() {
                    let ledger = self.ledger.clone();
                    let approval_clone = approval.clone();
                    tokio::spawn(async move {
                        cloud::dispatch_approval(cfg, approval_clone, ledger).await;
                    });
                }
                let outcome = self.approvals.wait(&approval.id).await?;
                if approval.kind != ApprovalKind::Tool {
                    let human_decision = !outcome.timed_out
                        && outcome.approval.decided_by.as_deref() != Some("timeout-fail-open")
                        && outcome.approval.decided_by.as_deref() != Some("timeout");
                    let approved = human_decision
                        && matches!(
                            outcome.decision,
                            Some(ApprovalDecision::AllowOnce) | Some(ApprovalDecision::AllowSession)
                        );
                    let label = if approved {
                        "approved"
                    } else if outcome.timed_out {
                        "timed_out"
                    } else {
                        "denied"
                    };
                    let response = approval_response(&outcome.approval).unwrap_or(Value::Null);
                    self.log_event(
                        NewEvent::new(self.session_id.as_str(), "tool_call")
                            .tool_name(tool_name.clone())
                            .decision(if approved { "allow" } else { "deny" })
                            .payload(json!({
                                "rule": rule_name,
                                "reason": rule.reason,
                                "tool": tool_name,
                                "approval_id": approval.id,
                                "approval_kind": approval.kind.as_str(),
                                "outcome": label,
                                "response": response,
                            })),
                    );
                    let reply = typed_gate_response_for(id, &outcome.approval);
                    self.write_stdout(&reply).await?;
                    return Ok(());
                }
                match outcome.decision {
                    Some(ApprovalDecision::AllowOnce) => {}
                    Some(ApprovalDecision::AllowSession) => {
                        self.allow_session.insert(key.clone());
                    }
                    _ => {
                        let outcome_label = if outcome.timed_out {
                            "timed_out"
                        } else {
                            "denied"
                        };
                        self.log_event(
                            NewEvent::new(self.session_id.as_str(), "tool_call")
                                .tool_name(tool_name.clone())
                                .decision("ask_human")
                                .payload(json!({
                                    "rule": rule_name,
                                    "reason": rule.reason,
                                    "tool": tool_name,
                                    "arguments": safe_args_value,
                                    "approval_id": approval.id,
                                    "outcome": outcome_label,
                                    "error_code": "BLACKBOX_APPROVAL_DENIED"
                                })),
                        );
                        let err = jsonrpc_error(
                            id,
                            ERR_APPROVAL_DENIED,
                            "BLACKBOX_APPROVAL_DENIED",
                            json!({
                                "approval_id": approval.id,
                                "status": outcome.approval.status,
                                "rule": rule_name,
                                "reason": rule.reason,
                                "tool": tool_name,
                                "session_id": self.session_id
                            }),
                        );
                        self.write_stdout(&err).await?;
                        return Ok(());
                    }
                }
            }
        }

        // (c3) Allowed (or approved): apply DLP redaction and forward.
        let force = rule.action == PolicyAction::Redact;
        let (redacted_args, reds) = self.engine.redact_json_value(&arguments, force);
        let mut outgoing = value.clone();
        if !reds.is_empty() {
            if method == "tools/call" {
                if let Some(params_mut) = outgoing.get_mut("params").and_then(Value::as_object_mut)
                {
                    params_mut.insert("arguments".to_string(), redacted_args.clone());
                }
            } else {
                let mut new_params = redacted_args.clone();
                if synthetic_path {
                    if let Some(obj) = new_params.as_object_mut() {
                        obj.remove("path");
                    }
                }
                if let Some(obj) = outgoing.get_mut("params").and_then(Value::as_object_mut) {
                    *obj = new_params.as_object().cloned().unwrap_or_default();
                }
            }
        }
        let wire_line = if reds.is_empty() {
            serde_json::to_string(value)?
        } else {
            serde_json::to_string(&outgoing)?
        };
        write_child_line(&self.child_stdin, &wire_line).await?;

        let wait_result = wait_for_response(resp_rx, id, Duration::from_secs(120)).await;
        let (failed, error_code, error_message) = match wait_result {
            WaitOutcome::Response(resp) => {
                if let Some(err_obj) = resp.get("error").filter(|e| !e.is_null()) {
                    let msg = err_obj
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("JSON-RPC error")
                        .to_string();
                    let code = err_obj
                        .get("code")
                        .map(|c| c.to_string())
                        .unwrap_or_default();
                    (
                        true,
                        Some(format!("MCP_ERROR {code}")),
                        Some(truncate_chars(&msg, 300)),
                    )
                } else if resp
                    .pointer("/result/isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    (
                        true,
                        Some("MCP_TOOL_ERROR".to_string()),
                        Some("tool returned isError=true".to_string()),
                    )
                } else {
                    (false, None, None)
                }
            }
            WaitOutcome::Timeout => (
                true,
                Some("MCP_NO_RESPONSE".to_string()),
                Some("no response from MCP server within 120s".to_string()),
            ),
            WaitOutcome::Closed => (
                true,
                Some("MCP_NO_RESPONSE".to_string()),
                Some("MCP server closed before responding".to_string()),
            ),
        };
        let loop_after = self.engine.record_tool_result(failed);
        let decision = if reds.is_empty() { "allow" } else { "redact" };
        let outcome = if failed { "error" } else { "ok" };
        let redaction_list: Vec<Value> = reds
            .iter()
            .map(|r| json!({"kind": r.kind, "token": r.token}))
            .collect();
        self.log_event(
            NewEvent::new(self.session_id.as_str(), "tool_call")
                .tool_name(tool_name.clone())
                .decision(decision)
                .redacted_count(reds.len() as i64)
                .payload(json!({
                    "rule": rule_name,
                    "reason": rule.reason,
                    "tool": tool_name,
                    "arguments": safe_args_value,
                    "outcome": outcome,
                    "approval_id": approval_id,
                    "error_code": error_code,
                    "error_message": error_message,
                    "redactions": redaction_list,
                    "loop_tripped_after": loop_after.tripped
                })),
        );
        Ok(())
    }
}

/// Run the MCP stdio shim around `opts.command`.
///
/// Returns the wrapped server's exit code.
pub async fn run_mcp_shim(opts: McpShimOptions) -> Result<i32, ProxyError> {
    if opts.command.is_empty() {
        return Err(ProxyError::Other(
            "mcp-shim requires a command to run after `--`".to_string(),
        ));
    }
    let home = bbox_core::ensure_home()?;
    let ledger = Arc::new(Ledger::open(&home)?);
    let session_id = std::env::var("BBOX_SESSION_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| gen_id("s"));
    let workspace = std::env::var("BBOX_WORKSPACE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir()?);

    let mut config = match opts.policy_config {
        Some(c) => c,
        None => match std::env::var("BBOX_POLICY_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(path) => PolicyConfig::from_yaml_file(Path::new(&path))?,
            None => PolicyConfig::preset("balanced")?,
        },
    };
    if let Some(budget) = opts.budget_override {
        config.budget.max_session_usd = budget;
    }
    config.validate()?;
    let engine = Arc::new(PolicyEngine::new(config, &workspace)?);
    ledger.create_session(
        &session_id,
        "mcp",
        &workspace.to_string_lossy(),
        engine.policy_hash(),
        None,
    )?;
    let timeout = opts
        .approval_timeout
        .unwrap_or_else(|| engine.approval_timeout());
    let approvals = Arc::new(
        ApprovalManager::new(ledger.clone(), timeout)
            .with_fail_closed(engine.config().approvals.fail_closed),
    );

    let mut child = Command::new(&opts.command[0])
        .args(&opts.command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .current_dir(&workspace)
        .spawn()
        .map_err(|e| ProxyError::Other(format!("failed to spawn `{}`: {e}", opts.command[0])))?;
    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| ProxyError::Other("child stdin unavailable".to_string()))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| ProxyError::Other("child stdout unavailable".to_string()))?;

    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let (resp_tx, mut resp_rx) = broadcast::channel::<Value>(256);

    let relay_tx = resp_tx.clone();
    let relay_stdout = stdout.clone();
    let mut relay = tokio::spawn(async move {
        let mut lines = BufReader::new(child_stdout).lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    if let Ok(value) = serde_json::from_str::<Value>(&line) {
                        let _ = relay_tx.send(value);
                    }
                    if write_stdout_line(&relay_stdout, &line).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    });
    // Only the relay task keeps a sender, so `resp_rx` closes as soon as the
    // child's stdout reaches EOF.
    drop(resp_tx);

    let mut ctx = ShimContext {
        ledger,
        engine,
        approvals,
        session_id,
        stdout,
        child_stdin: Arc::new(Mutex::new(child_stdin)),
        cloud: cloud::CloudConfig::from_env(),
        allow_session: HashSet::new(),
    };

    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let mut relay_finished = false;
    loop {
        tokio::select! {
            line_res = input.next_line() => {
                match line_res {
                    Ok(Some(line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<Value>(&line) {
                            Ok(value) => {
                                let method = value.get("method").and_then(Value::as_str).unwrap_or("");
                                let is_tool = method == "tools/call" || method == "resources/read";
                                if !is_tool || value.get("id").is_none() {
                                    write_child_line(&ctx.child_stdin, &line).await?;
                                    continue;
                                }
                                let id = value.get("id").cloned().unwrap_or(Value::Null);
                                ctx.handle_tool_call(&value, &id, method, &mut resp_rx).await?;
                            }
                            Err(_) => {
                                write_child_line(&ctx.child_stdin, &line).await?;
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
            _ = &mut relay => {
                relay_finished = true;
                break;
            }
        }
    }

    // Close the child's stdin and wait for the server to exit.
    {
        let mut guard = ctx.child_stdin.lock().await;
        let _ = guard.shutdown().await;
    }
    if !relay_finished {
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut relay).await;
    }
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    let code = match status {
        Ok(Ok(s)) => s.code().unwrap_or(1),
        _ => 1,
    };
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed_approval(kind: ApprovalKind) -> Approval {
        Approval {
            id: "apr_typed".to_string(),
            session_id: "s_typed".to_string(),
            ts_ms: 1,
            expires_at_ms: 10_000,
            tool_name: "ask_user".to_string(),
            summary: "Need input".to_string(),
            risk_reason: "Human input".to_string(),
            payload_json: "{}".to_string(),
            rule_name: Some("question_gate".to_string()),
            status: "approved".to_string(),
            decision: Some("allow_once".to_string()),
            decided_by: Some("synthetic-human".to_string()),
            decided_at_ms: Some(2),
            kind,
            response_json: Some(
                json!({
                    "kind": kind.as_str(),
                    "answers": {"environment": "staging"},
                    "feedback": {"note": "No production"}
                })
                .to_string(),
            ),
        }
    }

    #[test]
    fn typed_question_response_reaches_agent_as_structured_content() {
        let approval = typed_approval(ApprovalKind::Question);
        let reply = typed_gate_response(&json!(41), &approval, true);
        assert_eq!(reply["id"], 41);
        assert_eq!(reply["result"]["isError"], false);
        assert_eq!(
            reply["result"]["structuredContent"]["response"]["answers"]["environment"],
            "staging"
        );
        assert_eq!(
            reply["result"]["structuredContent"]["response"]["feedback"]["note"],
            "No production"
        );
        assert!(reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("staging"));
    }

    #[test]
    fn typed_timeout_fail_open_is_not_a_typed_approval() {
        let mut approval = typed_approval(ApprovalKind::Question);
        approval.status = "approved".to_string();
        approval.decision = Some("allow_once".to_string());
        approval.decided_by = Some("timeout-fail-open".to_string());
        approval.response_json = None;
        let reply = typed_gate_response_for(&json!(99), &approval);
        assert!(reply.get("result").is_none());
        assert_eq!(reply["error"]["code"], ERR_APPROVAL_DENIED);
        assert_eq!(reply["error"]["data"]["status"], "approved");
    }

    #[test]
    fn typed_denial_is_fail_closed_and_preserves_feedback() {
        let mut approval = typed_approval(ApprovalKind::Plan);
        approval.status = "denied".to_string();
        approval.decision = Some("deny".to_string());
        let reply = typed_gate_response(&json!("req-2"), &approval, false);
        assert!(reply.get("result").is_none());
        assert_eq!(reply["error"]["code"], ERR_APPROVAL_DENIED);
        assert_eq!(reply["error"]["data"]["kind"], "plan");
        assert_eq!(
            reply["error"]["data"]["response"]["feedback"]["note"],
            "No production"
        );
    }

    #[test]
    fn jsonrpc_error_shape() {
        let id = json!(7);
        let err = jsonrpc_error(
            &id,
            ERR_POLICY_BLOCK,
            "BLACKBOX_POLICY_BLOCK",
            json!({"rule": "destructive_shell_gate"}),
        );
        assert_eq!(err["jsonrpc"], "2.0");
        assert_eq!(err["id"], 7);
        assert_eq!(err["error"]["code"], -32001);
        assert_eq!(err["error"]["message"], "BLACKBOX_POLICY_BLOCK");
        assert_eq!(err["error"]["data"]["rule"], "destructive_shell_gate");
    }

    #[test]
    fn truncate_chars_is_unicode_safe() {
        assert_eq!(truncate_chars("abcdef", 3), "abc…");
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(truncate_chars("héllo wörld", 5), "héllo…");
    }

    #[test]
    fn safe_args_redacts_secrets_and_bounds_size() {
        let engine = PolicyEngine::from_spec("balanced", std::env::temp_dir()).unwrap();
        let args = json!({
            "command": "curl -H 'Authorization: Bearer sk_live_DEMO_DO_NOT_USE_998877'",
            "big": "x".repeat(5000)
        });
        let (value, compact) = safe_args(&engine, &args);
        let text = serde_json::to_string(&value).unwrap();
        assert!(!text.contains("sk_live_51N9x"));
        assert!(text.contains("[REDACTED:STRIPE_KEY:"));
        assert!(compact.chars().count() <= 4001);
    }
}
