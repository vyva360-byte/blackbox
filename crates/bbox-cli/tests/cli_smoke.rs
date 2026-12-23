// SPDX-License-Identifier: Apache-2.0
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bbox"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn run(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .current_dir(dir)
        .env("BBOX_HOME", home)
        .env_remove("BBOX_CLOUD_URL")
        .env_remove("BBOX_CLOUD_TOKEN")
        .env_remove("BBOX_UPSTREAM_OPENAI")
        .output()
        .expect("run bbox")
}

fn stdout_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

#[test]
fn version_and_help_list_all_subcommands() {
    let tmp = TempDir::new().unwrap();
    let out = run(tmp.path(), tmp.path(), &["--version"]);
    assert!(out.status.success(), "{}", stderr_str(&out));
    assert!(stdout_str(&out).contains("bbox 1.0.0"));

    let out = run(tmp.path(), tmp.path(), &["--help"]);
    assert!(out.status.success(), "{}", stderr_str(&out));
    let help = stdout_str(&out);
    for sub in [
        "wrap", "proxy", "log", "diff", "rewind", "policy", "ui", "doctor", "mcp-shim",
    ] {
        assert!(
            help.contains(sub),
            "help missing subcommand `{sub}`:\n{help}"
        );
    }
}

#[test]
fn policy_init_validate_and_fixture_test() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let policy_path = tmp.path().join("blackbox.strict.yaml");
    let out = run(
        tmp.path(),
        &home,
        &[
            "policy",
            "init",
            "--profile",
            "strict",
            "--out",
            policy_path.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", stderr_str(&out));
    assert!(stdout_str(&out).contains("wrote"));
    assert!(policy_path.is_file());

    let out = run(
        tmp.path(),
        &home,
        &[
            "policy",
            "validate",
            "--file",
            policy_path.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", stderr_str(&out));
    assert!(stdout_str(&out).contains("valid blackbox.yaml"));

    // Invalid YAML must fail validation.
    let bad = tmp.path().join("bad.yaml");
    fs::write(
        &bad,
        "version: 1\nrules:\n  - name: broken\n    action: nope\n",
    )
    .unwrap();
    let out = run(
        tmp.path(),
        &home,
        &["policy", "validate", "--file", bad.to_str().unwrap()],
    );
    assert!(
        !out.status.success(),
        "invalid policy unexpectedly validated"
    );

    // Blueprint verification gate: strict policy + rogue_session fixture.
    let root = repo_root();
    let strict = root.join("examples/blackbox.strict.yaml");
    let fixture = root.join("tests/fixtures/rogue_session.json");
    let out = run(
        &root,
        &home,
        &[
            "policy",
            "test",
            "--file",
            strict.to_str().unwrap(),
            "--fixture",
            fixture.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let text = stdout_str(&out);
    assert!(text.contains("PASS:"), "{text}");
    assert!(!text.contains("[FAIL]"), "{text}");
}

#[test]
fn proxy_dry_run_smoke_and_ui_headless_smoke() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let out = run(
        tmp.path(),
        &home,
        &[
            "proxy",
            "--port",
            "0",
            "--dry-run-smoke",
            "--no-ui",
            "--policy",
            "observe",
            "--budget",
            "10",
        ],
    );
    assert!(
        out.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let value: Value = serde_json::from_str(&stdout_str(&out)).expect("proxy smoke JSON");
    assert_eq!(value["ok"], true);
    assert_eq!(value["service"], "blackbox");
    assert_eq!(value["health"]["status"], "ok");
    assert!(value["port"].as_u64().unwrap() > 0);

    let out = run(
        tmp.path(),
        &home,
        &["ui", "--headless-smoke", "--policy", "balanced"],
    );
    assert!(
        out.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let value: Value = serde_json::from_str(&stdout_str(&out)).expect("ui smoke JSON");
    assert_eq!(value["ok"], true);
    assert_eq!(value["service"], "blackbox-ui");
    assert_eq!(value["checks"]["embedded_index"], true);
    assert_eq!(value["checks"]["api_status"], true);
    assert_eq!(value["checks"]["api_health"], true);
}

#[test]
fn doctor_audit_egress_and_log_json() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let out = run(
        tmp.path(),
        &home,
        &["doctor", "--verify-chain", "--audit-egress", "--json"],
    );
    assert!(
        out.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let value: Value = serde_json::from_str(&stdout_str(&out)).expect("doctor JSON");
    assert_eq!(value["ok"], true);
    assert_eq!(value["ledger"]["journal_mode"], "wal");
    assert_eq!(value["egress"]["telemetry"], false);
    assert_eq!(
        value["egress"]["default_egress"].as_array().unwrap().len(),
        0
    );
    assert_eq!(value["egress"]["local_bind"], "127.0.0.1");
    assert!(value["egress"]["proxied_upstreams"]["openai"].is_string());
    assert!(value["ports"].get("4242").is_some());

    let out = run(tmp.path(), &home, &["log", "--last", "5", "--json"]);
    assert!(out.status.success(), "{}", stderr_str(&out));
    let events: Value = serde_json::from_str(&stdout_str(&out)).expect("log JSON array");
    assert!(events.is_array());
}

#[test]
fn wrap_edit_diff_rewind_export_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::write(ws.join("alpha.txt"), "alpha original\n").unwrap();
    fs::write(ws.join("edit-me.txt"), "edit me original\n").unwrap();
    fs::write(ws.join("delete-me.txt"), "delete me original\n").unwrap();
    fs::write(ws.join("sub/nested.txt"), "nested original\n").unwrap();
    let original_alpha = fs::read(ws.join("alpha.txt")).unwrap();
    let original_edit = fs::read(ws.join("edit-me.txt")).unwrap();
    let original_delete = fs::read(ws.join("delete-me.txt")).unwrap();

    let exe = bin();
    let out = Command::new(&exe)
        .args([
            "wrap",
            "--no-ui",
            "--port",
            "0",
            "--policy",
            "observe",
            "--budget",
            "5.00",
            "--workspace",
            ws.to_str().unwrap(),
            "--",
        ])
        .arg(&exe)
        .args(["mock-agent", "--mode", "edit"])
        .current_dir(tmp.path())
        .env("BBOX_HOME", &home)
        .env_remove("BBOX_CLOUD_URL")
        .env_remove("BBOX_CLOUD_TOKEN")
        .output()
        .expect("run wrap");
    assert!(
        out.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let summary = stdout_str(&out);
    assert!(summary.contains("BLACKBOX session summary"), "{summary}");
    assert!(summary.contains("Rewind"), "{summary}");

    // Workspace really changed.
    assert_ne!(fs::read(ws.join("alpha.txt")).unwrap(), original_alpha);
    assert!(ws.join("edit-me.txt").is_file());
    assert!(!ws.join("delete-me.txt").exists());
    assert!(ws.join("new-file.txt").is_file());
    assert!(ws.join("nested/new2.txt").is_file());

    // Diff reports the edits.
    let out = run(&ws, &home, &["diff", "latest", "--json"]);
    assert!(out.status.success(), "{}", stderr_str(&out));
    let diff: Value = serde_json::from_str(&stdout_str(&out)).expect("diff JSON");
    assert!(diff["stats"]["modified"].as_u64().unwrap() >= 2, "{diff}");
    assert!(diff["stats"]["created"].as_u64().unwrap() >= 2, "{diff}");
    assert!(diff["stats"]["deleted"].as_u64().unwrap() >= 1, "{diff}");
    let modified_paths: Vec<String> = diff["modified"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert!(
        modified_paths.iter().any(|p| p == "alpha.txt"),
        "{modified_paths:?}"
    );
    assert!(
        modified_paths.iter().any(|p| p == "edit-me.txt"),
        "{modified_paths:?}"
    );
    assert!(diff["unified"]
        .as_str()
        .unwrap()
        .contains("blackbox mock-agent edit"));

    // Rewind restores the workspace bit-for-bit and moves created files to trash.
    let out = run(&ws, &home, &["rewind", "latest", "--json"]);
    assert!(out.status.success(), "{}", stderr_str(&out));
    let report: Value = serde_json::from_str(&stdout_str(&out)).expect("rewind JSON");
    assert_eq!(report["workspace_clean"], true, "{report}");
    assert_eq!(report["dry_run"], false);
    assert!(report["restored"].as_u64().unwrap() >= 2, "{report}");
    assert!(report["recreated"].as_u64().unwrap() >= 1, "{report}");
    assert!(report["trashed"].as_u64().unwrap() >= 2, "{report}");
    let session_id = report["session_id"].as_str().unwrap().to_string();

    assert_eq!(fs::read(ws.join("alpha.txt")).unwrap(), original_alpha);
    assert_eq!(fs::read(ws.join("edit-me.txt")).unwrap(), original_edit);
    assert_eq!(fs::read(ws.join("delete-me.txt")).unwrap(), original_delete);
    assert_eq!(
        fs::read(ws.join("sub/nested.txt")).unwrap(),
        b"nested original\n"
    );
    assert!(!ws.join("new-file.txt").exists());
    assert!(!ws.join("nested/new2.txt").exists());
    let trash = home.join("rewound").join(&session_id);
    assert!(
        trash.join("new-file.txt").is_file(),
        "trash: {}",
        trash.display()
    );
    assert!(trash.join("nested/new2.txt").is_file());

    // A second rewind is a no-op.
    let out = run(&ws, &home, &["rewind", "latest", "--json"]);
    assert!(out.status.success(), "{}", stderr_str(&out));
    let second: Value = serde_json::from_str(&stdout_str(&out)).expect("rewind JSON");
    assert_eq!(second["restored"].as_u64().unwrap(), 0);
    assert_eq!(second["trashed"].as_u64().unwrap(), 0);
    assert_eq!(second["workspace_clean"], true);

    // Export summary matches the blackbox.session.v1 schema.
    let export_path = tmp.path().join("export.json");
    let out = run(
        &ws,
        &home,
        &[
            "export",
            "--session",
            "latest",
            "--out",
            export_path.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", stderr_str(&out));
    let export: Value = serde_json::from_str(&fs::read_to_string(&export_path).unwrap()).unwrap();
    assert_eq!(export["schema"], "blackbox.session.v1");
    assert_eq!(export["session"]["id"], session_id);
    assert_eq!(export["chain"]["valid"], true);
    assert_eq!(export["digest"].as_str().unwrap().len(), 64);
    assert_eq!(export["session"]["status"], "completed");

    // Doctor still verifies the chain.
    let out = run(&ws, &home, &["doctor", "--verify-chain", "--json"]);
    assert!(
        out.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let doctor: Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(doctor["ok"], true);
    assert_eq!(doctor["chain"]["all_valid"], true);
}
