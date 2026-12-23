// SPDX-License-Identifier: Apache-2.0
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use bbox_core::Ledger;
use bbox_policy::PolicyConfig;
use serde_json::{json, Value};
use tempfile::TempDir;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bbox"))
}

struct Shim {
    child: Child,
    stdin: ChildStdin,
    reader: BufReader<ChildStdout>,
}

impl Shim {
    fn spawn(home: &Path, ws: &Path, session_id: &str, policy_file: &Path) -> Self {
        let exe = bin();
        let mut child = Command::new(&exe)
            .args(["mcp-shim", "--"])
            .arg(&exe)
            .arg("mock-mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env("BBOX_HOME", home)
            .env("BBOX_SESSION_ID", session_id)
            .env("BBOX_WORKSPACE", ws)
            .env("BBOX_POLICY_FILE", policy_file)
            .env_remove("BBOX_CLOUD_URL")
            .env_remove("BBOX_CLOUD_TOKEN")
            .spawn()
            .expect("spawn mcp-shim");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Self {
            child,
            stdin,
            reader: BufReader::new(stdout),
        }
    }

    fn send(&mut self, value: &Value) {
        writeln!(self.stdin, "{}", serde_json::to_string(value).unwrap()).unwrap();
        self.stdin.flush().unwrap();
    }

    fn read_line_json(&mut self) -> Value {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line).expect("read shim stdout");
        assert!(n > 0, "shim stdout closed unexpectedly");
        serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("non-JSON line on shim stdout ({e}): {line:?}"))
    }

    fn read_response(&mut self, id: i64) -> Value {
        loop {
            let value = self.read_line_json();
            let is_response = value.get("result").is_some() || value.get("error").is_some();
            if value.get("id") == Some(&json!(id)) && is_response {
                return value;
            }
        }
    }

    fn initialize(&mut self) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "shim-test", "version": "1.0" }
            }
        }));
        let resp = self.read_response(1);
        assert!(resp.get("result").is_some(), "initialize failed: {resp}");
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        resp
    }

    fn call_tool(&mut self, id: i64, name: &str, arguments: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }));
        self.read_response(id)
    }

    fn finish(mut self) {
        drop(self.stdin);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match self.child.try_wait().expect("try_wait") {
                Some(_) => break,
                None if Instant::now() > deadline => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
                None => std::thread::sleep(Duration::from_millis(25)),
            }
        }
    }
}

fn write_policy(dir: &Path, name: &str, config: &PolicyConfig) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, config.to_yaml_string().unwrap()).unwrap();
    path
}

fn wait_pending(ledger: &Ledger, session_id: &str) -> bbox_core::Approval {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let pending = ledger
            .list_approvals(Some(session_id), Some("pending"))
            .unwrap();
        if let Some(a) = pending.into_iter().next() {
            return a;
        }
        assert!(Instant::now() < deadline, "approval request did not appear");
        std::thread::sleep(Duration::from_millis(40));
    }
}

#[test]
fn mcp_shim_blocks_destructive_call_and_logs_chain() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let config = PolicyConfig::preset("strict").unwrap();
    let policy = write_policy(tmp.path(), "strict.yaml", &config);
    let sid = "s_shim_block";

    let mut shim = Shim::spawn(&home, &ws, sid, &policy);
    shim.initialize();
    let resp = shim.call_tool(
        2,
        "shell.exec",
        json!({ "command": "rm -rf ./sandbox-prod" }),
    );
    assert_eq!(resp["error"]["code"], -32001, "{resp}");
    assert_eq!(resp["error"]["message"], "BLACKBOX_POLICY_BLOCK");
    assert_eq!(resp["error"]["data"]["rule"], "destructive_shell_gate");
    shim.finish();

    let ledger = Ledger::open(&home).unwrap();
    let events = ledger.list_events(sid, None).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "tool_call");
    assert_eq!(events[0].decision, "block");
    assert_eq!(events[0].tool_name.as_deref(), Some("shell.exec"));
    assert!(events[0].payload_json.contains("BLACKBOX_POLICY_BLOCK"));
    let status = ledger.verify_chain(sid).unwrap();
    assert!(status.valid, "{:?}", status.error);
}

#[test]
fn mcp_shim_redacts_secrets_before_forwarding_and_never_persists_them() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let config = PolicyConfig::preset("balanced").unwrap();
    let policy = write_policy(tmp.path(), "balanced.yaml", &config);
    let sid = "s_shim_dlp";
    let stripe = "sk_live_DEMO_DO_NOT_USE_998877";
    let aws = "AKIAIOSFODNN7EXAMPLE";

    let mut shim = Shim::spawn(&home, &ws, sid, &policy);
    shim.initialize();
    let resp = shim.call_tool(
        2,
        "http.request",
        json!({
            "method": "GET",
            "url": "https://example.com/api",
            "body": format!("token={stripe} aws={aws}")
        }),
    );
    assert!(
        resp.get("error").is_none(),
        "call unexpectedly gated: {resp}"
    );
    let echoed = resp["result"]["echoed"]["body"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !echoed.contains(stripe),
        "raw Stripe key reached the MCP server: {echoed}"
    );
    assert!(
        !echoed.contains(aws),
        "raw AWS key reached the MCP server: {echoed}"
    );
    assert!(echoed.contains("[REDACTED:STRIPE_KEY:"), "{echoed}");
    assert!(echoed.contains("[REDACTED:AWS_KEY:"), "{echoed}");
    let stdout_text = serde_json::to_string(&resp).unwrap();
    assert!(!stdout_text.contains(stripe));
    assert!(!stdout_text.contains(aws));
    shim.finish();

    let ledger = Ledger::open(&home).unwrap();
    let events = ledger.list_events(sid, None).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, "redact");
    assert!(
        events[0].redacted_count >= 2,
        "redacted_count={}",
        events[0].redacted_count
    );
    assert!(!events[0].payload_json.contains(stripe));
    assert!(!events[0].payload_json.contains(aws));
    assert!(ledger.verify_chain(sid).unwrap().valid);
    ledger.checkpoint().unwrap();
    let db_bytes = fs::read(home.join("ledger.db")).unwrap();
    let db_text = String::from_utf8_lossy(&db_bytes);
    assert!(
        !db_text.contains(stripe),
        "raw Stripe key persisted in ledger.db"
    );
    assert!(!db_text.contains(aws), "raw AWS key persisted in ledger.db");
}

#[test]
fn mcp_shim_loop_breaker_trips_on_fourth_identical_call() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let mut config = PolicyConfig::preset("balanced").unwrap();
    config.loop_breaker.max_identical_tool_calls = 4;
    config.loop_breaker.max_consecutive_errors = 5;
    let policy = write_policy(tmp.path(), "loop.yaml", &config);
    let sid = "s_shim_loop";

    let mut shim = Shim::spawn(&home, &ws, sid, &policy);
    shim.initialize();
    for id in 2..=4 {
        let resp = shim.call_tool(id, "echo", json!({ "value": "same" }));
        assert!(
            resp.get("result").is_some(),
            "call {id} should pass: {resp}"
        );
    }
    let resp = shim.call_tool(5, "echo", json!({ "value": "same" }));
    assert_eq!(resp["error"]["code"], -32003, "{resp}");
    assert_eq!(resp["error"]["message"], "BLACKBOX_LOOP_DETECTED");
    assert_eq!(resp["error"]["data"]["reason"], "identical_tool_call_loop");
    shim.finish();

    let ledger = Ledger::open(&home).unwrap();
    let events = ledger.list_events(sid, None).unwrap();
    assert_eq!(events.len(), 4);
    assert_eq!(events[0].decision, "allow");
    assert_eq!(events[3].decision, "block");
    assert!(events[3].payload_json.contains("BLACKBOX_LOOP_DETECTED"));
    assert!(ledger.verify_chain(sid).unwrap().valid);
}

#[test]
fn mcp_shim_approval_gate_allow_once_then_deny_and_halt() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let mut config = PolicyConfig::preset("balanced").unwrap();
    config.loop_breaker.max_identical_tool_calls = 0;
    config.loop_breaker.max_consecutive_errors = 0;
    config.approvals.timeout_secs = 30;
    let policy = write_policy(tmp.path(), "gate.yaml", &config);
    let sid = "s_shim_gate";

    let mut shim = Shim::spawn(&home, &ws, sid, &policy);
    shim.initialize();

    // Send the gated call, then approve it out-of-band with `bbox approve`.
    shim.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "shell.exec", "arguments": { "command": "rm -rf ./sandbox-prod" } }
    }));
    let ledger = Ledger::open(&home).unwrap();
    let approval = wait_pending(&ledger, sid);
    assert_eq!(approval.tool_name, "shell.exec");
    assert_eq!(
        approval.rule_name.as_deref(),
        Some("destructive_shell_gate")
    );
    assert!(approval.payload_json.contains("rm -rf ./sandbox-prod"));

    let approve_out = Command::new(bin())
        .args(["approve", &approval.id, "--allow-once", "--actor", "test"])
        .env("BBOX_HOME", &home)
        .output()
        .expect("bbox approve");
    assert!(
        approve_out.status.success(),
        "{}",
        String::from_utf8_lossy(&approve_out.stderr)
    );
    let resp = shim.read_response(2);
    assert!(resp.get("result").is_some(), "approved call failed: {resp}");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.starts_with("ok:shell.exec:"), "{text}");

    // Second gated call → deny + halt.
    shim.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "shell.exec", "arguments": { "command": "rm -rf ./sandbox-prod-2" } }
    }));
    let approval2 = wait_pending(&ledger, sid);
    assert_ne!(approval2.id, approval.id);
    let deny_out = Command::new(bin())
        .args([
            "approve",
            &approval2.id,
            "--deny",
            "--halt",
            "--actor",
            "test",
        ])
        .env("BBOX_HOME", &home)
        .output()
        .expect("bbox approve deny");
    assert!(deny_out.status.success());
    let resp2 = shim.read_response(3);
    assert_eq!(resp2["error"]["code"], -32002, "{resp2}");
    assert_eq!(resp2["error"]["message"], "BLACKBOX_APPROVAL_DENIED");
    assert_eq!(resp2["error"]["data"]["approval_id"], approval2.id);
    shim.finish();

    let stored1 = ledger.get_approval(&approval.id).unwrap().unwrap();
    assert_eq!(stored1.status, "approved");
    assert_eq!(stored1.decision.as_deref(), Some("allow_once"));
    assert_eq!(stored1.decided_by.as_deref(), Some("test"));
    let stored2 = ledger.get_approval(&approval2.id).unwrap().unwrap();
    assert_eq!(stored2.status, "denied");
    assert!(ledger.session_halted(sid).unwrap());
    let events = ledger.list_events(sid, None).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].decision, "allow");
    assert_eq!(events[1].decision, "ask_human");
    assert!(events[1].payload_json.contains("\"outcome\":\"denied\""));
    assert!(ledger.verify_chain(sid).unwrap().valid);
}

#[test]
fn mcp_shim_refuses_tool_calls_after_deny_and_halt() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let mut config = PolicyConfig::preset("balanced").unwrap();
    config.loop_breaker.max_identical_tool_calls = 0;
    config.loop_breaker.max_consecutive_errors = 0;
    config.approvals.timeout_secs = 30;
    let policy = write_policy(tmp.path(), "halt.yaml", &config);
    let sid = "s_shim_halt_enforcement";

    let mut shim = Shim::spawn(&home, &ws, sid, &policy);
    shim.initialize();
    shim.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "shell.exec", "arguments": { "command": "rm -rf ./sandbox-prod" } }
    }));
    let ledger = Ledger::open(&home).unwrap();
    let approval = wait_pending(&ledger, sid);
    let deny_out = Command::new(bin())
        .args([
            "approve",
            &approval.id,
            "--deny",
            "--halt",
            "--actor",
            "test",
        ])
        .env("BBOX_HOME", &home)
        .output()
        .expect("bbox approve deny");
    assert!(deny_out.status.success());
    let resp = shim.read_response(2);
    assert_eq!(resp["error"]["code"], -32002, "{resp}");

    // The halted session must reject subsequent tool calls instead of
    // forwarding them to the wrapped MCP server.
    let resp = shim.call_tool(3, "echo", json!({ "value": "after halt" }));
    assert_eq!(resp["error"]["code"], -32004, "{resp}");
    assert_eq!(resp["error"]["message"], "BLACKBOX_SESSION_HALTED");
    shim.finish();

    let events = ledger.list_events(sid, None).unwrap();
    assert_eq!(events.len(), 2);
    assert!(events[1].payload_json.contains("BLACKBOX_SESSION_HALTED"));
    assert_eq!(events[1].decision, "block");
    assert!(ledger.verify_chain(sid).unwrap().valid);
}
