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

use bbox_core::{gen_id, now_ms, Approval, Ledger, NewEvent, PolicyAction};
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

fn spawn_cloud_approval_resume(
    cfg: cloud::CloudConfig,
    approval: Approval,
    ledger: Arc<Ledger>,
    fail_closed: bool,
) {
    if approval.status != "pending" || approval.expires_at_ms <= now_ms() + 500 {
        return;
    }
    tokio::spawn(async move {
        cloud::dispatch_approval(cfg, approval, ledger, fail_closed).await;
    });
}

fn resume_pending_cloud_approvals(
    ledger: &Arc<Ledger>,
    session_id: &str,
    cloud: &Option<cloud::CloudConfig>,
    fail_closed: bool,
) {
    let Some(cfg) = cloud.clone() else {
        return;
    };
    if let Ok(pending) = ledger.list_approvals(Some(session_id), Some("pending")) {
        for approval in pending {
            spawn_cloud_approval_resume(cfg.clone(), approval, ledger.clone(), fail_closed);
        }
    }
}

fn restored_allow_session(ledger: &Ledger, session_id: &str) -> HashSet<String> {
    let mut allow_session = HashSet::new();
    if let Ok(approved) = ledger.list_approvals(Some(session_id), Some("approved")) {
        for approval in approved {
            if approval.decision.as_deref() == Some("allow_session") {
                allow_session.insert(
                    approval
                        .rule_name
                        .clone()
                        .unwrap_or_else(|| approval.tool_name.clone()),
                );
            }
        }
    }
    allow_session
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
    approval_fail_closed: bool,
}

impl ShimContext {
    fn resume_cloud_approval(&self, approval: &Approval) {
        let Some(cfg) = self.cloud.clone() else {
            return;
        };
        spawn_cloud_approval_resume(
            cfg,
            approval.clone(),
            self.ledger.clone(),
            self.approval_fail_closed,
        );
    }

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
                let summary = format!("{tool_name} {}", truncate_chars(&safe_args_text, 180));
                let approval = self.approvals.request(
                    &self.session_id,
                    &tool_name,
                    &summary,
                    &rule.reason,
                    &safe_args_text,
                    rule_name.as_deref(),
                )?;
                approval_id = Some(approval.id.clone());
                eprintln!(
                    "[BLACKBOX] approval required id={} rule={} tool={} reason={} — approve in the Web UI/API or run: bbox approve {} --allow-once|--allow-session|--deny",
                    approval.id, key, tool_name, rule.reason, approval.id
                );
                if let Some(cfg) = self.cloud.clone() {
                    let ledger = self.ledger.clone();
                    let approval_clone = approval.clone();
                    let fail_closed = self.approval_fail_closed;
                    tokio::spawn(async move {
                        cloud::dispatch_approval(cfg, approval_clone, ledger, fail_closed).await;
                    });
                }
                let outcome = self.approvals.wait(&approval.id).await?;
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

    let allow_session = restored_allow_session(&ledger, &session_id);
    let cloud = cloud::CloudConfig::from_env();
    let approval_fail_closed = engine.config().approvals.fail_closed;
    let mut ctx = ShimContext {
        ledger: ledger.clone(),
        engine,
        approvals,
        session_id,
        stdout,
        child_stdin: Arc::new(Mutex::new(child_stdin)),
        cloud,
        allow_session,
        approval_fail_closed,
    };
    resume_pending_cloud_approvals(
        &ledger,
        &ctx.session_id,
        &ctx.cloud,
        ctx.approval_fail_closed,
    );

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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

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
    fn restored_allow_session_uses_persisted_rule_names() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path()).unwrap());
        ledger
            .create_session("s_restart", "mcp", "/tmp", "hash", Some(now_ms()))
            .unwrap();
        for (id, tool, rule, decision) in [
            ("apr_allow_once", "shell.exec", "rule_a", "allow_once"),
            ("apr_allow_session", "fs.write", "rule_b", "allow_session"),
            ("apr_denied", "shell.exec", "rule_c", "deny"),
        ] {
            ledger
                .create_approval(&bbox_core::NewApproval {
                    id: id.to_string(),
                    session_id: "s_restart".to_string(),
                    ts_ms: now_ms(),
                    expires_at_ms: now_ms() + 30_000,
                    tool_name: tool.to_string(),
                    summary: "restart fixture".to_string(),
                    risk_reason: "test".to_string(),
                    payload_json: "{}".to_string(),
                    rule_name: Some(rule.to_string()),
                })
                .unwrap();
            ledger.decide_approval(id, decision, "test", false).unwrap();
        }
        let restored = restored_allow_session(&ledger, "s_restart");
        assert_eq!(restored.len(), 1);
        assert!(restored.contains("rule_b"));
        assert!(!restored.contains("rule_a"));
        assert!(!restored.contains("rule_c"));
    }

    #[derive(Clone)]
    struct RestartCloud {
        requests: Arc<StdMutex<Vec<Value>>>,
        waits: Arc<AtomicUsize>,
    }

    #[tokio::test]
    async fn restart_redispatches_only_live_pending_approvals() {
        use axum::extract::State;
        use axum::routing::{get, post};
        use axum::{Json, Router};

        let cloud = RestartCloud {
            requests: Arc::new(StdMutex::new(Vec::new())),
            waits: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route(
                "/v1/approvals/request",
                post(
                    |State(state): State<RestartCloud>, Json(body): Json<Value>| async move {
                        let id = body
                            .get("approval_id")
                            .and_then(Value::as_str)
                            .unwrap_or("apr_missing")
                            .to_string();
                        state.requests.lock().unwrap().push(body);
                        Json(json!({ "id": id, "status": "pending" }))
                    },
                ),
            )
            .route(
                "/v1/approvals/{id}/wait",
                get(
                    |State(state): State<RestartCloud>,
                     axum::extract::Path(id): axum::extract::Path<String>| async move {
                        state.waits.fetch_add(1, Ordering::SeqCst);
                        let expires_at_ms = state
                            .requests
                            .lock()
                            .unwrap()
                            .iter()
                            .find(|body| {
                                body.get("approval_id").and_then(Value::as_str) == Some(id.as_str())
                            })
                            .and_then(|body| body.get("expires_at_ms").and_then(Value::as_i64))
                            .unwrap_or_else(|| now_ms() + 30_000);
                        Json(json!({
                            "id": id,
                            "session_id": "s_restart",
                            "status": "approved",
                            "decision": "allow_session",
                            "decided_by": "cloud",
                            "expires_at_ms": expires_at_ms,
                            "halt": false
                        }))
                    },
                ),
            )
            .with_state(cloud.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path()).unwrap());
        ledger
            .create_session("s_restart", "mcp", "/tmp", "hash", Some(now_ms()))
            .unwrap();
        for (id, expires_at_ms, status) in [
            ("apr_live", now_ms() + 30_000, "pending"),
            ("apr_expired", now_ms() - 10_000, "pending"),
            ("apr_done", now_ms() + 30_000, "approved"),
        ] {
            ledger
                .create_approval(&bbox_core::NewApproval {
                    id: id.to_string(),
                    session_id: "s_restart".to_string(),
                    ts_ms: now_ms(),
                    expires_at_ms,
                    tool_name: "shell.exec".to_string(),
                    summary: "restart fixture".to_string(),
                    risk_reason: "test".to_string(),
                    payload_json: "{}".to_string(),
                    rule_name: Some("destructive_shell_gate".to_string()),
                })
                .unwrap();
            if status != "pending" {
                ledger
                    .decide_approval(id, "allow_once", "test", false)
                    .unwrap();
            }
        }
        let cfg = cloud::CloudConfig {
            base_url: format!("http://{addr}"),
            token: "test-token".to_string(),
        };
        resume_pending_cloud_approvals(&ledger, "s_restart", &Some(cfg), true);

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let sent = cloud.requests.lock().unwrap().clone();
            if sent.iter().any(|body| body["approval_id"] == "apr_live") {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "live approval was not re-dispatched"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(cloud.requests.lock().unwrap().len(), 1);
        assert_eq!(cloud.requests.lock().unwrap()[0]["approval_id"], "apr_live");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let local = ledger.get_approval("apr_live").unwrap().unwrap();
            if local.decision.as_deref() == Some("allow_session") {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "cloud re-dispatch did not decide the approval"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(cloud.waits.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            ledger.get_approval("apr_expired").unwrap().unwrap().status,
            "pending"
        );
        assert_eq!(
            ledger.get_approval("apr_done").unwrap().unwrap().status,
            "approved"
        );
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
