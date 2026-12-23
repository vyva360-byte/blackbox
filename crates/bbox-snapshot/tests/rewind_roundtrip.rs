// SPDX-License-Identifier: Apache-2.0
mod common;

use std::collections::BTreeMap;
use std::fs;

use bbox_core::NewEvent;
use common::{sha_of, write_bytes, write_file, TestEnv};

const BASELINE_FILES: &[&str] = &[
    "README.md",
    "Cargo.toml",
    "src/main.rs",
    "src/lib.rs",
    "src/a.rs",
    "src/b.rs",
    "src/c.rs",
    "src/d.rs",
    "src/e.rs",
    "src/f.rs",
    "docs/guide.md",
    "docs/api.md",
    "config/app.toml",
    "scripts/run.sh",
    "data/values.txt",
];

const MODIFIED_FILES: &[&str] = &[
    "README.md",
    "Cargo.toml",
    "src/main.rs",
    "src/lib.rs",
    "src/a.rs",
    "src/b.rs",
    "src/c.rs",
    "src/d.rs",
    "src/e.rs",
    "src/f.rs",
];

const DELETED_FILES: &[&str] = &["docs/guide.md", "docs/api.md"];

const CREATED_FILES: &[(&str, &str)] = &[
    ("new.txt", "created new file\n"),
    ("nested/new1.txt", "created nested file\n"),
    ("nested/deep/new2.txt", "created deeply nested file\n"),
];

#[test]
fn rewind_roundtrip_restores_baseline_and_trashes_new_files() {
    let env = TestEnv::new();
    let ws = env.ws.path();
    let engine = env.engine();

    env.ledger
        .append_event(NewEvent::new(&env.session_id, "session_start"))
        .expect("record start event");

    for name in BASELINE_FILES {
        write_file(
            ws,
            name,
            &format!("baseline content for {name}\nline 2\nline 3\n"),
        );
    }
    // Ignored directories exist before the baseline and must never be tracked.
    write_file(ws, "node_modules/pkg/index.js", "module.exports = 1;\n");
    write_file(ws, ".git/config", "[core]\n\trepositoryformatversion = 0\n");

    let baseline: BTreeMap<&str, String> = BASELINE_FILES
        .iter()
        .map(|name| (*name, sha_of(ws, name)))
        .collect();

    // Baseline snapshot.
    let report = engine.begin_session().expect("begin session");
    assert_eq!(report.tracked_files, BASELINE_FILES.len());
    assert_eq!(report.blobs_stored, BASELINE_FILES.len());
    assert_eq!(report.skipped_large, 0);

    // Idempotent second call.
    let again = engine.begin_session().expect("begin session again");
    assert_eq!(again.tracked_files, BASELINE_FILES.len());
    assert_eq!(again.blobs_stored, 0);
    assert_eq!(
        env.ledger
            .list_file_snapshots(&env.session_id)
            .unwrap()
            .len(),
        BASELINE_FILES.len()
    );
    assert_eq!(
        env.ledger
            .list_file_versions(&env.session_id)
            .unwrap()
            .len(),
        BASELINE_FILES.len()
    );

    let snapshots = env.ledger.list_file_snapshots(&env.session_id).unwrap();
    let paths: Vec<&str> = snapshots.iter().map(|s| s.path.as_str()).collect();
    assert!(!paths.contains(&"node_modules/pkg/index.js"));
    assert!(!paths.contains(&".git/config"));
    assert!(paths.contains(&"src/main.rs"));
    for snap in &snapshots {
        assert_eq!(snap.state_before, "present");
        assert!(snap.sha256_before.is_some());
        assert_eq!(
            snap.sha256_before.as_deref(),
            Some(baseline[snap.path.as_str()].as_str())
        );
    }

    // Simulate agent activity: 10 modified, 2 deleted, 3 created.
    for name in MODIFIED_FILES {
        write_file(
            ws,
            name,
            &format!("agent edit for {name}\nline 2 changed\n"),
        );
    }
    for name in DELETED_FILES {
        fs::remove_file(ws.join(name)).expect("delete baseline file");
    }
    for (name, content) in CREATED_FILES {
        write_file(ws, name, content);
    }
    // Ignored content changes must be invisible to snapshots.
    write_file(ws, "node_modules/pkg/index.js", "module.exports = 2;\n");
    write_file(ws, ".git/config", "[core]\n\teditor = agent\n");

    let refresh = engine.refresh().expect("refresh");
    assert_eq!(refresh.added, 3, "created files");
    assert_eq!(refresh.modified, 10, "modified files");
    assert_eq!(refresh.deleted, 2, "deleted files");
    assert_eq!(refresh.unchanged, 3, "untouched files");

    // Ledger now tracks the three created files with an absent baseline state.
    let snapshots = env.ledger.list_file_snapshots(&env.session_id).unwrap();
    assert_eq!(snapshots.len(), 18);
    for (name, _) in CREATED_FILES {
        let snap = snapshots
            .iter()
            .find(|s| s.path == *name)
            .expect("created snapshot row");
        assert_eq!(snap.state_before, "absent");
        assert_eq!(snap.sha256_before, None);
        assert_eq!(snap.state_after.as_deref(), Some("present"));
    }
    let guide = env
        .ledger
        .get_file_snapshot(&env.session_id, "docs/guide.md")
        .unwrap()
        .expect("deleted snapshot row");
    assert_eq!(guide.state_after.as_deref(), Some("absent"));
    assert_eq!(guide.sha256_after, None);

    // Diff against baseline.
    let diff = engine.diff(None).expect("diff");
    assert_eq!(diff.stats.modified, 10);
    assert_eq!(diff.stats.created, 3);
    assert_eq!(diff.stats.deleted, 2);
    assert_eq!(diff.modified.len(), 10);
    assert_eq!(diff.created.len(), 3);
    assert_eq!(diff.deleted.len(), 2);
    assert!(diff.stats.additions > 0);
    assert!(diff.stats.deletions > 0);
    assert!(diff.unified.contains("--- a/README.md"));
    assert!(diff.unified.contains("+++ b/README.md"));
    assert!(diff.unified.contains("--- a/new.txt"));
    assert!(diff.unified.contains("+created new file"));
    assert!(diff.unified.contains("-baseline content for docs/guide.md"));
    let readme = diff
        .modified
        .iter()
        .find(|f| f.path == "README.md")
        .unwrap();
    assert_eq!(readme.status, "modified");
    assert!(!readme.binary);
    assert!(readme.additions >= 2);
    assert!(readme.deletions >= 2);
    assert!(readme.before_sha256.is_some());
    assert!(readme.after_sha256.is_some());
    let new_txt = diff.created.iter().find(|f| f.path == "new.txt").unwrap();
    assert_eq!(new_txt.before_sha256, None);
    assert!(new_txt.after_sha256.is_some());
    let api = diff
        .deleted
        .iter()
        .find(|f| f.path == "docs/api.md")
        .unwrap();
    assert_eq!(api.status, "deleted");
    assert!(api.before_sha256.is_some());
    assert_eq!(api.after_sha256, None);
    let changed_paths: Vec<&str> = diff
        .modified
        .iter()
        .chain(diff.created.iter())
        .chain(diff.deleted.iter())
        .map(|f| f.path.as_str())
        .collect();
    for untouched in ["config/app.toml", "scripts/run.sh", "data/values.txt"] {
        assert!(!changed_paths.contains(&untouched));
    }
    assert!(!changed_paths.contains(&"node_modules/pkg/index.js"));

    // Dry-run: report actions without touching the workspace.
    let dry = engine.rewind(None, true).expect("dry-run rewind");
    assert!(dry.dry_run);
    assert_eq!(dry.step, None);
    assert_eq!(dry.restored, 10);
    assert_eq!(dry.recreated, 2);
    assert_eq!(dry.trashed, 3);
    assert_eq!(dry.unchanged, 3);
    assert!(!dry.workspace_clean);
    assert_eq!(dry.actions.len(), 18);
    assert!(dry
        .actions
        .iter()
        .any(|a| a.action == "restore" && a.path == "README.md"));
    assert!(dry
        .actions
        .iter()
        .any(|a| a.action == "recreate" && a.path == "docs/guide.md"));
    assert!(dry
        .actions
        .iter()
        .any(|a| a.action == "trash" && a.path == "new.txt"));
    assert!(dry
        .actions
        .iter()
        .any(|a| a.action == "unchanged" && a.path == "config/app.toml"));
    assert_eq!(
        fs::read_to_string(ws.join("README.md")).unwrap(),
        "agent edit for README.md\nline 2 changed\n"
    );
    assert!(ws.join("new.txt").exists());
    assert!(!ws.join("docs/guide.md").exists());
    assert!(
        !engine.rewound_dir().exists(),
        "dry-run must not create trash files"
    );

    // Real rewind.
    let report = engine.rewind(None, false).expect("rewind");
    assert!(!report.dry_run);
    assert!(
        report.workspace_clean,
        "workspace should match baseline after rewind"
    );
    assert_eq!(report.restored, 10);
    assert_eq!(report.recreated, 2);
    assert_eq!(report.trashed, 3);
    assert_eq!(report.unchanged, 3);
    assert_eq!(report.actions.len(), 18);

    for name in BASELINE_FILES {
        let got = sha_of(ws, name);
        assert_eq!(&got, &baseline[name], "{name} must be restored bit-for-bit");
    }
    assert_eq!(
        fs::read_to_string(ws.join("README.md")).unwrap(),
        "baseline content for README.md\nline 2\nline 3\n"
    );
    for (name, _) in CREATED_FILES {
        assert!(
            !ws.join(name).exists(),
            "{name} should be moved out of the workspace"
        );
        let trashed = engine.rewound_dir().join(name);
        assert!(
            trashed.exists(),
            "{name} should exist in the recoverable trash folder"
        );
    }
    assert_eq!(
        fs::read_to_string(engine.rewound_dir().join("nested/deep/new2.txt")).unwrap(),
        "created deeply nested file\n"
    );
    // Empty directories created during the session are cleaned up.
    assert!(
        !ws.join("nested").exists(),
        "empty directories created by the session should be removed"
    );

    // Ignored files were never touched.
    assert_eq!(
        fs::read_to_string(ws.join("node_modules/pkg/index.js")).unwrap(),
        "module.exports = 2;\n"
    );
    assert!(fs::read_to_string(ws.join(".git/config"))
        .unwrap()
        .contains("agent"));

    // Second rewind is idempotent.
    let second = engine.rewind(None, false).expect("second rewind");
    assert!(second.workspace_clean);
    assert_eq!(second.restored, 0);
    assert_eq!(second.recreated, 0);
    assert_eq!(second.trashed, 0);
    assert_eq!(second.unchanged, 18);
    assert!(second.actions.iter().all(|a| a.action == "unchanged"));
    assert!(engine.rewound_dir().join("new.txt").exists());

    // Empty diff after rewind.
    let clean_diff = engine.diff(None).expect("diff after rewind");
    assert_eq!(clean_diff.stats.modified, 0);
    assert_eq!(clean_diff.stats.created, 0);
    assert_eq!(clean_diff.stats.deleted, 0);
    assert!(clean_diff.unified.is_empty());

    // The event hash chain is intact after snapshot activity.
    let chain = env
        .ledger
        .verify_chain(&env.session_id)
        .expect("verify chain");
    assert!(chain.valid, "{:?}", chain.error);
}

#[test]
fn binary_files_roundtrip_and_diff_as_binary() {
    let env = TestEnv::new();
    let ws = env.ws.path();
    let engine = env.engine();

    let original = [0u8, 1, 2, 3, 255, 0, 42, 9];
    write_bytes(ws, "assets/logo.bin", &original);
    write_file(ws, "note.txt", "hello\n");
    engine.begin_session().expect("begin");

    let changed = [0u8, 1, 2, 3, 0, 77, 255, 10, 20];
    write_bytes(ws, "assets/logo.bin", &changed);
    engine.refresh().expect("refresh");

    let diff = engine.diff(None).expect("diff");
    assert_eq!(diff.modified.len(), 1);
    let file = &diff.modified[0];
    assert_eq!(file.path, "assets/logo.bin");
    assert!(file.binary);
    assert_eq!(
        file.unified,
        "Binary files a/assets/logo.bin and b/assets/logo.bin differ\n"
    );
    assert_eq!(file.additions, 0);
    assert_eq!(file.deletions, 0);

    let report = engine.rewind(None, false).expect("rewind");
    assert!(report.workspace_clean);
    assert_eq!(report.restored, 1);
    assert_eq!(fs::read(ws.join("assets/logo.bin")).unwrap(), original);
}

#[test]
fn trash_collision_keeps_previous_trashed_copy() {
    let env = TestEnv::new();
    let ws = env.ws.path();
    let engine = env.engine();

    write_file(ws, "keep.txt", "keep\n");
    engine.begin_session().expect("begin");

    write_file(ws, "scratch.txt", "first version\n");
    engine.refresh().expect("refresh 1");
    engine.rewind(None, false).expect("rewind 1");

    write_file(ws, "scratch.txt", "second version\n");
    engine.refresh().expect("refresh 2");
    let report = engine.rewind(None, false).expect("rewind 2");
    assert!(report.workspace_clean);
    assert!(engine.rewound_dir().join("scratch.txt").exists());
    assert!(engine.rewound_dir().join("scratch.txt.1").exists());
    assert_eq!(
        fs::read_to_string(engine.rewound_dir().join("scratch.txt")).unwrap(),
        "first version\n"
    );
    assert_eq!(
        fs::read_to_string(engine.rewound_dir().join("scratch.txt.1")).unwrap(),
        "second version\n"
    );
}

#[test]
fn missing_workspace_returns_error() {
    let env = TestEnv::new();
    let missing = env.ws.path().join("does-not-exist");
    let engine = bbox_snapshot::SnapshotEngine::open(
        env.home.path(),
        &missing,
        env.ledger.clone(),
        &env.session_id,
    )
    .expect("engine construction");
    let err = engine
        .begin_session()
        .expect_err("missing workspace must fail");
    assert!(matches!(err, bbox_snapshot::SnapshotError::Invalid(_)));
    let err = engine
        .diff(None)
        .expect_err("missing workspace diff must fail");
    assert!(matches!(err, bbox_snapshot::SnapshotError::Invalid(_)));
}
