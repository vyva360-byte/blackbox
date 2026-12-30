// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;
use std::time::Instant;

#[cfg(unix)]
use bbox_snapshot::SnapshotConfig;
use bbox_snapshot::SnapshotError;
use common::{write_file, TestEnv};

#[cfg(unix)]
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn read_file(root: &Path, name: &str) -> String {
    fs::read_to_string(root.join(name)).unwrap()
}

#[cfg(unix)]
#[test]
fn guarded_plan_rejects_replacement_addition_and_deletion() {
    let env = TestEnv::new();
    write_file(env.ws.path(), "reviewed.txt", "baseline");
    write_file(env.ws.path(), "other.txt", "untouched");
    let engine = env.engine();
    engine.begin_session().unwrap();
    write_file(env.ws.path(), "reviewed.txt", "reviewed");
    let (_, proof) = engine.preview_rewind(None).unwrap();
    write_file(env.ws.path(), "reviewed.txt", "unreviewed replacement");
    write_file(env.ws.path(), "added.txt", "unreviewed new");
    fs::remove_file(env.ws.path().join("other.txt")).unwrap();
    let err = env
        .engine()
        .confirm_rewind(None, &proof, deadline())
        .unwrap_err();
    assert!(matches!(err, SnapshotError::StalePlan));
    assert_eq!(
        read_file(env.ws.path(), "reviewed.txt"),
        "unreviewed replacement"
    );
    assert_eq!(read_file(env.ws.path(), "added.txt"), "unreviewed new");
    assert!(!env.ws.path().join("other.txt").exists());
    assert!(!env.home.path().join("rewound").exists());
}

#[cfg(unix)]
#[test]
fn distinct_engine_confirmations_serialize_and_only_one_can_apply() {
    let env = TestEnv::new();
    write_file(env.ws.path(), "file.txt", "baseline");
    let a = env.engine();
    let b = env.engine();
    a.begin_session().unwrap();
    write_file(env.ws.path(), "file.txt", "changed");
    let (_, pa) = a.preview_rewind(None).unwrap();
    let (_, pb) = b.preview_rewind(None).unwrap();
    assert_eq!(pa, pb);
    let (one, two) = std::thread::scope(|scope| {
        let first = scope.spawn(|| a.confirm_rewind(None, &pa, deadline()));
        let second = scope.spawn(|| b.confirm_rewind(None, &pb, deadline()));
        (first.join().unwrap(), second.join().unwrap())
    });
    assert!(matches!(
        (&one, &two),
        (Ok(_), Err(SnapshotError::StalePlan)) | (Err(SnapshotError::StalePlan), Ok(_))
    ));
    assert_eq!(read_file(env.ws.path(), "file.txt"), "baseline");
}

#[cfg(unix)]
#[test]
fn expired_engine_receipt_and_tracked_oversize_fail_closed() {
    let env = TestEnv::new();
    write_file(env.ws.path(), "file.txt", "old");
    let config = SnapshotConfig {
        max_file_bytes: 8,
        ..Default::default()
    };
    let engine = env.engine_with(config);
    engine.begin_session().unwrap();
    write_file(env.ws.path(), "file.txt", "new");
    let (_, proof) = engine.preview_rewind(None).unwrap();
    assert!(matches!(
        engine.confirm_rewind(None, &proof, Instant::now()),
        Err(SnapshotError::StalePlan)
    ));
    assert_eq!(read_file(env.ws.path(), "file.txt"), "new");
    write_file(env.ws.path(), "file.txt", "too large to fingerprint");
    assert!(matches!(
        engine.preview_rewind(None),
        Err(SnapshotError::StalePlan)
    ));
    assert_eq!(
        read_file(env.ws.path(), "file.txt"),
        "too large to fingerprint"
    );
    // Explicit direct CLI engine path retains oversized restore semantics.
    assert!(engine.rewind(None, false).unwrap().workspace_clean);
    assert_eq!(read_file(env.ws.path(), "file.txt"), "old");
}

#[cfg(unix)]
#[test]
fn mode_drift_and_symlink_target_do_not_authorize_overwrite() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let env = TestEnv::new();
    let path = env.ws.path().join("file.txt");
    write_file(env.ws.path(), "file.txt", "old");
    let engine = env.engine();
    engine.begin_session().unwrap();
    write_file(env.ws.path(), "file.txt", "new");
    let (_, proof) = engine.preview_rewind(None).unwrap();
    let original = fs::metadata(&path).unwrap().permissions().mode();
    fs::set_permissions(&path, fs::Permissions::from_mode(original ^ 0o100)).unwrap();
    assert!(matches!(
        engine.confirm_rewind(None, &proof, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert_eq!(read_file(env.ws.path(), "file.txt"), "new");

    let (_, proof) = engine.preview_rewind(None).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("outside.txt");
    fs::write(&outside_file, "untouched").unwrap();
    fs::remove_file(&path).unwrap();
    symlink(&outside_file, &path).unwrap();
    assert!(matches!(
        engine.confirm_rewind(None, &proof, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert!(fs::symlink_metadata(&path)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read_to_string(outside_file).unwrap(), "untouched");
}

#[cfg(unix)]
#[test]
fn proof_from_another_canonical_workspace_cannot_commit() {
    let env = TestEnv::new();
    write_file(env.ws.path(), "file.txt", "old");
    let engine = env.engine();
    engine.begin_session().unwrap();
    write_file(env.ws.path(), "file.txt", "reviewed");
    let (_, proof) = engine.preview_rewind(None).unwrap();
    let other = tempfile::tempdir().unwrap();
    write_file(other.path(), "file.txt", "reviewed");
    let other_engine = bbox_snapshot::SnapshotEngine::open(
        env.home.path(),
        other.path(),
        env.ledger.clone(),
        &env.session_id,
    )
    .unwrap();
    assert!(matches!(
        other_engine.confirm_rewind(None, &proof, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert_eq!(read_file(other.path(), "file.txt"), "reviewed");
    assert_eq!(read_file(env.ws.path(), "file.txt"), "reviewed");
}

#[cfg(unix)]
#[test]
fn later_corrupt_target_blob_is_rejected_before_first_write() {
    let env = TestEnv::new();
    write_file(env.ws.path(), "a.txt", "old a");
    write_file(env.ws.path(), "z.txt", "old z");
    let engine = env.engine();
    engine.begin_session().unwrap();
    let target = common::sha_of(env.ws.path(), "z.txt");
    write_file(env.ws.path(), "a.txt", "new a");
    write_file(env.ws.path(), "z.txt", "new z");
    let (_, proof) = engine.preview_rewind(None).unwrap();
    fs::write(
        bbox_snapshot::scan::blob_path(env.home.path(), &target),
        "corrupt",
    )
    .unwrap();
    assert!(engine.confirm_rewind(None, &proof, deadline()).is_err());
    assert_eq!(read_file(env.ws.path(), "a.txt"), "new a");
    assert_eq!(read_file(env.ws.path(), "z.txt"), "new z");
}

#[cfg(unix)]
#[test]
fn same_path_replacement_with_identical_files_rejects_old_preview() {
    use std::os::unix::fs::MetadataExt;

    let env = TestEnv::new();
    let ws = env.ws.path();
    write_file(ws, "file.txt", "baseline");
    let engine = env.engine();
    engine.begin_session().unwrap();
    write_file(ws, "file.txt", "reviewed change");
    let (_, proof) = engine.preview_rewind(None).unwrap();
    let canonical = fs::canonicalize(ws).unwrap();
    let physical = fs::metadata(ws).unwrap();
    let original = env.home.path().join("original-root");

    fs::rename(ws, &original).unwrap();
    fs::create_dir(ws).unwrap();
    fs::copy(original.join("file.txt"), ws.join("file.txt")).unwrap();
    assert_eq!(fs::canonicalize(ws).unwrap(), canonical);
    let replacement = fs::metadata(ws).unwrap();
    assert_ne!(
        (physical.dev(), physical.ino()),
        (replacement.dev(), replacement.ino())
    );
    assert_eq!(
        fs::metadata(original.join("file.txt")).unwrap().mode(),
        fs::metadata(ws.join("file.txt")).unwrap().mode()
    );

    // The old engine rejects changed physical identity directly, and a fresh
    // engine (as used by the HTTP endpoint) rejects the fingerprint mismatch.
    assert!(matches!(
        engine.confirm_rewind(None, &proof, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert!(matches!(
        env.engine().confirm_rewind(None, &proof, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert_eq!(read_file(ws, "file.txt"), "reviewed change");
    assert_eq!(read_file(&original, "file.txt"), "reviewed change");
    assert!(!env.home.path().join("rewound").exists());
}

#[cfg(unix)]
#[test]
fn root_replaced_by_symlink_to_moved_original_requires_new_preview() {
    use std::os::unix::fs::symlink;

    let env = TestEnv::new();
    let ws = env.ws.path();
    write_file(ws, "file.txt", "baseline");
    let engine = env.engine();
    engine.begin_session().unwrap();
    write_file(ws, "file.txt", "reviewed");
    let (_, proof) = engine.preview_rewind(None).unwrap();
    let original = env.home.path().join("moved-root");
    fs::rename(ws, &original).unwrap();
    symlink(&original, ws).unwrap();
    assert!(matches!(
        engine.confirm_rewind(None, &proof, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert!(matches!(
        env.engine().confirm_rewind(None, &proof, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert_eq!(read_file(&original, "file.txt"), "reviewed");
    assert!(fs::symlink_metadata(ws).unwrap().file_type().is_symlink());
    fs::remove_file(ws).unwrap();
    fs::rename(&original, ws).unwrap();
}

#[cfg(not(unix))]
#[test]
fn unsupported_guarded_identity_never_falls_back_to_direct_rewind() {
    let env = TestEnv::new();
    write_file(env.ws.path(), "file.txt", "old");
    let engine = env.engine();
    engine.begin_session().unwrap();
    write_file(env.ws.path(), "file.txt", "new");
    assert!(matches!(
        engine.preview_rewind(None),
        Err(SnapshotError::RewindIdentityUnavailable)
    ));
    assert!(matches!(
        engine.confirm_rewind(
            None,
            "untrusted",
            Instant::now() + std::time::Duration::from_secs(60)
        ),
        Err(SnapshotError::RewindIdentityUnavailable)
    ));
    assert_eq!(read_file(env.ws.path(), "file.txt"), "new");
    // The existing explicitly invoked direct CLI contract remains available.
    assert!(engine.rewind(None, false).unwrap().workspace_clean);
    assert_eq!(read_file(env.ws.path(), "file.txt"), "old");
}
