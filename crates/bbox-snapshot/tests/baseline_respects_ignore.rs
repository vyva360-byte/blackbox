// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;

use bbox_snapshot::SnapshotConfig;
use common::{write_file, TestEnv};

#[test]
fn baseline_respects_gitignore_blackboxignore_skip_dirs_and_limits() {
    let env = TestEnv::new();
    let ws = env.ws.path();
    let config = SnapshotConfig {
        max_file_bytes: 1024,
        extra_ignore: vec!["*.tmp".to_string(), "scratch".to_string()],
    };
    let engine = env.engine_with(config);

    write_file(ws, "keep.txt", "keep\n");
    write_file(ws, "sub/keep2.txt", "keep2\n");
    write_file(ws, ".env", "SECRET=demo\n");
    write_file(ws, ".gitignore", "ignored.txt\n");
    write_file(ws, ".blackboxignore", "secret.local\n");
    write_file(ws, "ignored.txt", "gitignored\n");
    write_file(ws, "secret.local", "locally ignored\n");
    write_file(ws, "node_modules/pkg/index.js", "x\n");
    write_file(ws, "target/debug/out.bin", "out\n");
    write_file(ws, "large.txt", &"x".repeat(4096));
    write_file(ws, "temp.tmp", "temp\n");
    write_file(ws, "scratch/note.txt", "scratch\n");

    let report = engine.begin_session().expect("begin");
    assert_eq!(
        report.skipped_large, 1,
        "large.txt should be counted as skipped"
    );

    let snapshots = env.ledger.list_file_snapshots(&env.session_id).unwrap();
    let tracked: Vec<&str> = snapshots.iter().map(|s| s.path.as_str()).collect();
    for expected in [
        "keep.txt",
        "sub/keep2.txt",
        ".env",
        ".gitignore",
        ".blackboxignore",
    ] {
        assert!(
            tracked.contains(&expected),
            "{expected} should be tracked, got {tracked:?}"
        );
    }
    for excluded in [
        "ignored.txt",
        "secret.local",
        "node_modules/pkg/index.js",
        "target/debug/out.bin",
        "large.txt",
        "temp.tmp",
        "scratch/note.txt",
    ] {
        assert!(
            !tracked.contains(&excluded),
            "{excluded} must not be tracked"
        );
    }
    assert_eq!(report.tracked_files, tracked.len());
    assert_eq!(tracked.len(), 5);

    // The baseline blob for keep.txt exists at blobs/<prefix>/<sha>.
    let keep_sha = bbox_core::sha256_hex(b"keep\n");
    let blob = engine.blobs_dir().join(&keep_sha[..2]).join(&keep_sha);
    assert!(blob.exists(), "baseline blob missing at {}", blob.display());
    assert_eq!(fs::read_to_string(blob).unwrap(), "keep\n");

    // Rewind leaves ignored and oversized files alone.
    write_file(ws, "keep.txt", "changed\n");
    write_file(ws, "untracked.tmp", "still ignored\n");
    engine.refresh().expect("refresh");
    let diff = engine.diff(None).expect("diff");
    assert_eq!(diff.stats.modified, 1);
    assert_eq!(diff.stats.created, 0);
    assert_eq!(diff.stats.deleted, 0);
    assert!(diff.modified[0].path == "keep.txt");

    let rewind = engine.rewind(None, false).expect("rewind");
    assert!(rewind.workspace_clean);
    assert_eq!(rewind.restored, 1);
    assert_eq!(rewind.trashed, 0);
    assert_eq!(fs::read_to_string(ws.join("keep.txt")).unwrap(), "keep\n");
    assert!(ws.join("large.txt").exists());
    assert_eq!(
        fs::read_to_string(ws.join("large.txt")).unwrap(),
        "x".repeat(4096)
    );
    assert_eq!(
        fs::read_to_string(ws.join("untracked.tmp")).unwrap(),
        "still ignored\n"
    );
    assert!(ws.join("ignored.txt").exists());
    assert!(ws.join("secret.local").exists());
    assert!(ws.join("node_modules/pkg/index.js").exists());
}

#[test]
fn rewind_restores_a_tracked_file_that_grew_past_the_size_limit() {
    let env = TestEnv::new();
    let ws = env.ws.path();
    let config = SnapshotConfig {
        max_file_bytes: 1024,
        extra_ignore: vec![],
    };
    let engine = env.engine_with(config);

    // Starts under the limit, so it is part of the protected baseline.
    write_file(ws, "grow.txt", "small baseline\n");
    engine.begin_session().expect("begin");

    // The agent balloons it past `max_file_bytes` during the session.
    write_file(ws, "grow.txt", &"y".repeat(8192));
    engine.refresh().expect("refresh");
    let rewind = engine.rewind(None, false).expect("rewind");

    assert!(rewind.workspace_clean);
    // The oversized file is absent from the scan, so rewind reports it as
    // recreated rather than restored; either counter proves it was recovered.
    assert_eq!(rewind.restored + rewind.recreated, 1);
    assert_eq!(
        fs::read_to_string(ws.join("grow.txt")).unwrap(),
        "small baseline\n",
        "tracked file must be restored even after growing past max_file_bytes"
    );
}
