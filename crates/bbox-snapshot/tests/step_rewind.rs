// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::thread::sleep;
use std::time::Duration;

use bbox_core::NewEvent;
use common::{write_file, TestEnv};

#[test]
fn rewind_to_step_restores_state_at_that_event_then_full_rewind_restores_baseline() {
    let env = TestEnv::new();
    let ws = env.ws.path();
    let engine = env.engine();

    write_file(ws, "a.txt", "v0\n");
    write_file(ws, "b.txt", "b0\n");
    write_file(ws, "c.txt", "c0\n");
    write_file(ws, "d.txt", "d0\n");
    engine.begin_session().expect("begin");

    // First change: a.txt -> v1.
    write_file(ws, "a.txt", "v1\n");
    sleep(Duration::from_millis(15));
    let r1 = engine.refresh().expect("refresh 1");
    assert_eq!(r1.modified, 1);

    let versions = env.ledger.list_file_versions(&env.session_id).unwrap();
    let v1 = versions
        .iter()
        .rfind(|v| v.path == "a.txt" && v.state == "present")
        .expect("a.txt v1 version");
    assert_eq!(
        v1.sha256.as_deref(),
        Some(bbox_core::sha256_hex(b"v1\n").as_str())
    );
    let step1 = env
        .ledger
        .append_event(NewEvent::new(&env.session_id, "checkpoint").ts_ms(v1.ts_ms))
        .expect("mk step event");

    // Second wave: a.txt -> v2, b.txt -> b1, delete c.txt, create e.txt.
    sleep(Duration::from_millis(15));
    write_file(ws, "a.txt", "v2\n");
    write_file(ws, "b.txt", "b1\n");
    fs::remove_file(ws.join("c.txt")).expect("delete c.txt");
    write_file(ws, "e.txt", "e0\n");
    let r2 = engine.refresh().expect("refresh 2");
    assert_eq!(r2.modified, 2);
    assert_eq!(r2.deleted, 1);
    assert_eq!(r2.added, 1);

    // Diff current workspace against the state at step1.
    let diff = engine.diff(Some(step1.seq)).expect("diff at step");
    let modified_paths: Vec<&str> = diff.modified.iter().map(|f| f.path.as_str()).collect();
    assert!(diff.modified.iter().any(|f| f.path == "a.txt"));
    assert!(diff.modified.iter().any(|f| f.path == "b.txt"));
    assert_eq!(modified_paths.len(), 2);
    assert_eq!(diff.created.len(), 1);
    assert_eq!(diff.created[0].path, "e.txt");
    assert_eq!(diff.deleted.len(), 1);
    assert_eq!(diff.deleted[0].path, "c.txt");
    let a_diff = diff.modified.iter().find(|f| f.path == "a.txt").unwrap();
    assert!(a_diff.unified.contains("+v2"));
    assert!(a_diff.unified.contains("-v1"));

    // Dry-run rewind to step1 leaves everything untouched.
    let dry = engine
        .rewind(Some(step1.seq), true)
        .expect("dry-run step rewind");
    assert!(dry.dry_run);
    assert_eq!(dry.step, Some(step1.seq));
    assert_eq!(dry.restored, 2);
    assert_eq!(dry.recreated, 1);
    assert_eq!(dry.trashed, 1);
    assert_eq!(dry.unchanged, 1);
    assert!(!dry.workspace_clean);
    assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "v2\n");

    // Real rewind to step1.
    let report = engine.rewind(Some(step1.seq), false).expect("step rewind");
    assert!(
        report.workspace_clean,
        "workspace should match state at step1"
    );
    assert_eq!(report.restored, 2);
    assert_eq!(report.recreated, 1);
    assert_eq!(report.trashed, 1);
    assert_eq!(report.unchanged, 1);
    assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "v1\n");
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "b0\n");
    assert_eq!(fs::read_to_string(ws.join("c.txt")).unwrap(), "c0\n");
    assert_eq!(fs::read_to_string(ws.join("d.txt")).unwrap(), "d0\n");
    assert!(
        !ws.join("e.txt").exists(),
        "e.txt must be trashed for step rewind"
    );
    assert_eq!(
        fs::read_to_string(engine.rewound_dir().join("e.txt")).unwrap(),
        "e0\n"
    );

    // Full rewind to the baseline.
    let full = engine.rewind(None, false).expect("full rewind");
    assert!(full.workspace_clean, "workspace should match baseline");
    assert_eq!(full.restored, 1, "only a.txt differs from baseline");
    assert_eq!(full.recreated, 0);
    assert_eq!(full.trashed, 0);
    assert_eq!(full.unchanged, 4);
    assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "v0\n");
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "b0\n");
    assert_eq!(fs::read_to_string(ws.join("c.txt")).unwrap(), "c0\n");
    assert_eq!(fs::read_to_string(ws.join("d.txt")).unwrap(), "d0\n");
    assert!(!ws.join("e.txt").exists());
    let clean = engine.diff(None).expect("diff after full rewind");
    assert_eq!(clean.stats.modified, 0);
    assert_eq!(clean.stats.created, 0);
    assert_eq!(clean.stats.deleted, 0);
}

#[test]
fn rewind_to_unknown_step_is_an_error() {
    let env = TestEnv::new();
    let ws = env.ws.path();
    let engine = env.engine();
    write_file(ws, "a.txt", "a0\n");
    engine.begin_session().expect("begin");
    let err = engine
        .rewind(Some(987_654), false)
        .expect_err("unknown step");
    assert!(matches!(err, bbox_snapshot::SnapshotError::Invalid(_)));
    let err = engine.diff(Some(987_654)).expect_err("unknown step diff");
    assert!(matches!(err, bbox_snapshot::SnapshotError::Invalid(_)));
}
