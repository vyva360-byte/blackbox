// SPDX-License-Identifier: Apache-2.0
mod common;

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use bbox_snapshot::{SnapshotConfig, SnapshotError};
use common::{write_file, TestEnv};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn read_file(root: &Path, name: &str) -> String {
    fs::read_to_string(root.join(name)).unwrap()
}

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
    let err = env.engine().confirm_rewind(None, &proof, deadline()).unwrap_err();
    assert!(matches!(err, SnapshotError::StalePlan));
    assert_eq!(read_file(env.ws.path(), "reviewed.txt"), "unreviewed replacement");
    assert_eq!(read_file(env.ws.path(), "added.txt"), "unreviewed new");
    assert!(!env.ws.path().join("other.txt").exists());
    assert!(!env.home.path().join("rewound").exists());
}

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
    assert_eq!(read_file(env.ws.path(), "file.txt"), "too large to fingerprint");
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
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_to_string(outside_file).unwrap(), "untouched");
}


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
        env.home.path(), other.path(), env.ledger.clone(), &env.session_id,
    ).unwrap();
    assert!(matches!(
        other_engine.confirm_rewind(None, &proof, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert_eq!(read_file(other.path(), "file.txt"), "reviewed");
    assert_eq!(read_file(env.ws.path(), "file.txt"), "reviewed");
}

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
    fs::write(bbox_snapshot::scan::blob_path(env.home.path(), &target), "corrupt").unwrap();
    assert!(engine.confirm_rewind(None, &proof, deadline()).is_err());
    assert_eq!(read_file(env.ws.path(), "a.txt"), "new a");
    assert_eq!(read_file(env.ws.path(), "z.txt"), "new z");
}
