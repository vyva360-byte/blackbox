// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

use common::{write_file, TestEnv};

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut check: F) -> bool {
    let start = Instant::now();
    loop {
        if check() {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        sleep(Duration::from_millis(50));
    }
}

#[test]
fn watcher_catches_edit_and_created_file() {
    let env = TestEnv::new();
    let ws = env.ws.path().to_path_buf();
    write_file(&ws, "watched.txt", "v0\n");

    let engine = Arc::new(env.engine());
    engine.begin_session().expect("begin");
    let handle = engine.start_watcher().expect("start watcher");

    write_file(&ws, "watched.txt", "v1\n");
    let v1_sha = bbox_core::sha256_hex(b"v1\n");
    let ledger = env.ledger.clone();
    let sid = env.session_id.clone();
    let caught_edit = wait_until(Duration::from_secs(4), || {
        ledger
            .list_file_versions(&sid)
            .map(|vs| {
                vs.iter()
                    .rfind(|v| v.path == "watched.txt" && v.state == "present")
                    .and_then(|v| v.sha256.clone())
                    .as_deref()
                    == Some(v1_sha.as_str())
            })
            .unwrap_or(false)
    });
    assert!(caught_edit, "watcher did not record the edit within 4s");

    write_file(&ws, "extra.txt", "created under watch\n");
    let ledger = env.ledger.clone();
    let sid = env.session_id.clone();
    let caught_create = wait_until(Duration::from_secs(4), || {
        ledger
            .get_file_snapshot(&sid, "extra.txt")
            .map(|s| s.is_some())
            .unwrap_or(false)
    });
    assert!(
        caught_create,
        "watcher did not record the created file within 4s"
    );

    let extra = env
        .ledger
        .get_file_snapshot(&env.session_id, "extra.txt")
        .unwrap()
        .expect("extra snapshot");
    assert_eq!(extra.state_before, "absent");
    assert_eq!(extra.state_after.as_deref(), Some("present"));
    assert_eq!(
        extra.sha256_after.as_deref(),
        Some(bbox_core::sha256_hex(b"created under watch\n").as_str())
    );

    // Dropping the handle stops and joins the watcher thread promptly.
    let drop_start = Instant::now();
    drop(handle);
    assert!(
        drop_start.elapsed() < Duration::from_secs(3),
        "watcher handle took too long to stop"
    );

    let diff = engine.diff(None).expect("diff after watcher edits");
    assert_eq!(diff.stats.modified, 1);
    assert_eq!(diff.stats.created, 1);

    let rewind = engine
        .rewind(None, false)
        .expect("rewind after watcher edits");
    assert!(rewind.workspace_clean);
    assert_eq!(fs::read_to_string(ws.join("watched.txt")).unwrap(), "v0\n");
    assert!(!ws.join("extra.txt").exists());
}
