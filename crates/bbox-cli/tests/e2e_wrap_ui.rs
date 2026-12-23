// SPDX-License-Identifier: Apache-2.0
use std::fs;
use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use bbox_core::{sha256_file, Ledger};
use bbox_policy::PolicyConfig;
use serde_json::{json, Value};
use tempfile::TempDir;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bbox"))
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind free port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

async fn get_json(client: &reqwest::Client, url: &str) -> Option<Value> {
    match client.get(url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let text = resp.text().await.ok()?;
            serde_json::from_str(&text).ok()
        }
        _ => None,
    }
}

async fn post_json(client: &reqwest::Client, url: &str, body: &Value) -> (u16, Value) {
    let resp = client
        .post(url)
        .header("content-type", "application/json")
        .body(serde_json::to_string(body).unwrap())
        .send()
        .await
        .expect("POST request");
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
    (status, value)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrap_mock_agent_approve_and_deny_via_web_api_then_rewind() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(workspace.join("sub")).unwrap();
    fs::write(workspace.join("alpha.txt"), "alpha baseline\n").unwrap();
    fs::write(workspace.join("edit-me.txt"), "edit-me baseline\n").unwrap();
    fs::write(workspace.join("delete-me.txt"), "delete-me baseline\n").unwrap();
    fs::write(workspace.join("keep.txt"), "keep baseline\n").unwrap();
    fs::write(workspace.join("sub/nested.txt"), "nested baseline\n").unwrap();
    let baseline_paths = [
        "alpha.txt",
        "edit-me.txt",
        "delete-me.txt",
        "keep.txt",
        "sub/nested.txt",
    ];
    let mut baseline_hashes = Vec::new();
    for rel in baseline_paths {
        baseline_hashes.push((rel, sha256_file(&workspace.join(rel)).unwrap()));
    }

    // Effective policy: balanced preset (rm -rf → ask_human destructive_shell_gate).
    let mut config = PolicyConfig::preset("balanced").unwrap();
    config.approvals.timeout_secs = 60;
    let policy_path = tmp.path().join("policy.yaml");
    fs::write(&policy_path, config.to_yaml_string().unwrap()).unwrap();

    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let exe = bin();
    let child = tokio::process::Command::new(&exe)
        .args([
            "wrap",
            "--port",
            &port.to_string(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--budget",
            "5.00",
            "--workspace",
            workspace.to_str().unwrap(),
            "--",
        ])
        .arg(&exe)
        .args(["mock-agent", "--mode", "e2e"])
        .current_dir(tmp.path())
        .env("BBOX_HOME", &home)
        .env_remove("BBOX_CLOUD_URL")
        .env_remove("BBOX_CLOUD_TOKEN")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn bbox wrap");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);

    // Wait for the Web UI API and the first pending approval from the MCP shim child.
    let first = loop {
        let approvals = get_json(&client, &format!("{base}/api/approvals?status=pending")).await;
        if let Some(value) = approvals {
            if let Some(list) = value.get("approvals").and_then(Value::as_array) {
                if let Some(first) = list.first() {
                    break first.clone();
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "first approval did not appear via the Web UI API"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    assert_eq!(first["tool_name"], "shell.exec");
    assert_eq!(first["rule_name"], "destructive_shell_gate");
    assert!(
        first["payload_json"]
            .as_str()
            .unwrap_or_default()
            .contains("sandbox-prod"),
        "approval payload: {first}"
    );
    assert_eq!(first["status"], "pending");
    let first_id = first["id"].as_str().unwrap().to_string();

    // Approve the first gated call through the Web UI API.
    let (status, approved) = post_json(
        &client,
        &format!("{base}/api/approvals/{first_id}/decision"),
        &json!({ "decision": "allow_once", "actor": "e2e-test" }),
    )
    .await;
    assert_eq!(status, 200, "approve failed: {approved}");
    assert_eq!(approved["status"], "approved");
    assert_eq!(approved["decision"], "allow_once");
    assert_eq!(approved["decided_by"], "e2e-test");

    // Wait for the second gated call, then Deny & Halt through the Web UI API.
    let second = loop {
        let approvals = get_json(&client, &format!("{base}/api/approvals?status=pending")).await;
        if let Some(value) = approvals {
            if let Some(list) = value.get("approvals").and_then(Value::as_array) {
                if let Some(next) = list.iter().find(|a| a["id"] != first_id.as_str()) {
                    break next.clone();
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "second approval did not appear via the Web UI API"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let second_id = second["id"].as_str().unwrap().to_string();
    assert!(second["payload_json"]
        .as_str()
        .unwrap_or_default()
        .contains("sandbox-prod-2"));
    let (status, denied) = post_json(
        &client,
        &format!("{base}/api/approvals/{second_id}/decision"),
        &json!({ "decision": "deny", "halt": true, "actor": "e2e-test" }),
    )
    .await;
    assert_eq!(status, 200, "deny failed: {denied}");
    assert_eq!(denied["status"], "denied");
    assert_eq!(denied["decision"], "deny");

    // The wrapped mock agent should finish cleanly and bbox wrap should print its summary.
    let output = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output())
        .await
        .expect("bbox wrap did not exit in time")
        .expect("wait bbox wrap");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "wrap exited with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("BLACKBOX session summary"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("Status  : halted"), "stdout:\n{stdout}");
    assert!(stdout.contains("2 tool"), "stdout:\n{stdout}");
    assert!(stdout.contains("Rewind"), "stdout:\n{stdout}");

    // Files were modified during the session before rewind.
    assert!(fs::read_to_string(workspace.join("alpha.txt"))
        .unwrap()
        .contains("blackbox mock-agent edit"));
    assert!(!workspace.join("delete-me.txt").exists());
    assert!(workspace.join("new-file.txt").is_file());

    // Inspect ledger state written by the MCP shim + Web UI API.
    let ledger = Ledger::open(&home).unwrap();
    let session = ledger.latest_session().unwrap().expect("session recorded");
    assert_eq!(session.id, first["session_id"].as_str().unwrap());
    assert_eq!(session.status, "halted");
    let stats = ledger.session_stats(&session.id).unwrap();
    assert_eq!(stats.tool_calls, 2, "stats: {stats:?}");
    assert!(stats.chain.valid, "chain: {:?}", stats.chain.error);
    let events = ledger.list_events(&session.id, None).unwrap();
    let allowed_event = events
        .iter()
        .find(|e| e.decision == "allow")
        .expect("allowed tool_call event");
    assert_eq!(allowed_event.tool_name.as_deref(), Some("shell.exec"));
    assert_eq!(
        allowed_event
            .payload_json
            .matches("\"outcome\":\"ok\"")
            .count(),
        1
    );
    let denied_event = events
        .iter()
        .find(|e| e.decision == "ask_human")
        .expect("denied tool_call event");
    assert!(denied_event.payload_json.contains("\"outcome\":\"denied\""));
    assert!(denied_event
        .payload_json
        .contains("BLACKBOX_APPROVAL_DENIED"));

    // Operator-initiated atomic rewind via CLI.
    let rewind = StdCommand::new(bin())
        .args(["rewind", "latest", "--json"])
        .current_dir(&workspace)
        .env("BBOX_HOME", &home)
        .output()
        .expect("run bbox rewind");
    assert!(
        rewind.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&rewind.stderr)
    );
    let report: Value = serde_json::from_slice(&rewind.stdout).expect("rewind JSON");
    assert_eq!(report["workspace_clean"], true, "{report}");
    assert_eq!(report["dry_run"], false);
    assert!(report["restored"].as_u64().unwrap() >= 2, "{report}");
    assert!(report["recreated"].as_u64().unwrap() >= 1, "{report}");
    assert!(report["trashed"].as_u64().unwrap() >= 2, "{report}");
    assert_eq!(report["session_id"], session.id);

    for (rel, expected) in &baseline_hashes {
        let actual = sha256_file(&workspace.join(rel)).unwrap();
        assert_eq!(&actual, expected, "file {rel} was not restored bit-for-bit");
    }
    assert!(!workspace.join("new-file.txt").exists());
    assert!(!workspace.join("nested/new2.txt").exists());
    let trash = home.join("rewound").join(&session.id);
    assert!(
        trash.join("new-file.txt").is_file(),
        "trash dir: {}",
        trash.display()
    );
    assert!(trash.join("nested/new2.txt").is_file());

    // Doctor still passes after the full flow.
    let doctor = StdCommand::new(bin())
        .args(["doctor", "--verify-chain", "--json"])
        .current_dir(&workspace)
        .env("BBOX_HOME", &home)
        .output()
        .expect("run bbox doctor");
    assert!(
        doctor.status.success(),
        "{}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let doctor_json: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(doctor_json["ok"], true);
    assert_eq!(doctor_json["chain"]["all_valid"], true);
}
