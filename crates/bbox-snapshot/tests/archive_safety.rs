// SPDX-License-Identifier: Apache-2.0
#![cfg(unix)]
mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::time::{Duration, Instant};

use bbox_snapshot::SnapshotError;
use common::{write_file, TestEnv};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

#[test]
fn invalid_archive_objects_preflight_before_any_workspace_write() {
    for invalid in [
        "root",
        "session",
        "nested",
        "file-prefix",
        "leaf",
        "dangling",
    ] {
        let env = TestEnv::new();
        let sentinel = tempfile::tempdir().unwrap();
        write_file(sentinel.path(), "sentinel.txt", "keep sentinel");
        let outside = sentinel.path().canonicalize().unwrap();
        write_file(env.ws.path(), "a.txt", "baseline");
        let engine = env.engine();
        engine.begin_session().unwrap();
        write_file(env.ws.path(), "a.txt", "changed");
        write_file(env.ws.path(), "nested/new.txt", "new");
        let (_, proof) = engine.preview_rewind(None).unwrap();
        assert!(!engine.rewound_dir().exists());
        let root = env.home.path().join("rewound");
        let session = engine.rewound_dir();
        let nested = session.join("nested");
        let leaf = nested.join("new.txt");
        match invalid {
            "root" => symlink(&outside, &root).unwrap(),
            "session" => {
                fs::create_dir(&root).unwrap();
                symlink(&outside, &session).unwrap();
            }
            "nested" => {
                fs::create_dir_all(&session).unwrap();
                symlink(&outside, &nested).unwrap();
            }
            "file-prefix" => {
                fs::create_dir_all(&session).unwrap();
                fs::write(&nested, b"keep prefix").unwrap();
            }
            "leaf" | "dangling" => {
                fs::create_dir_all(&nested).unwrap();
                let target = if invalid == "leaf" {
                    outside.join("sentinel.txt")
                } else {
                    outside.join("absent.txt")
                };
                symlink(target, &leaf).unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            engine.confirm_rewind(None, &proof, deadline()).is_err(),
            "{invalid}"
        );
        assert!(engine.rewind(None, true).is_err(), "{invalid}");
        assert!(engine.rewind(None, false).is_err(), "{invalid}");
        assert_eq!(fs::read(env.ws.path().join("a.txt")).unwrap(), b"changed");
        assert_eq!(
            fs::read(env.ws.path().join("nested/new.txt")).unwrap(),
            b"new"
        );
        assert_eq!(
            fs::read(outside.join("sentinel.txt")).unwrap(),
            b"keep sentinel"
        );
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
        match invalid {
            "root" => assert_eq!(fs::read_link(root).unwrap(), outside),
            "session" => assert_eq!(fs::read_link(session).unwrap(), outside),
            "nested" => assert_eq!(fs::read_link(nested).unwrap(), outside),
            "file-prefix" => assert_eq!(fs::read(nested).unwrap(), b"keep prefix"),
            "leaf" => assert_eq!(fs::read_link(leaf).unwrap(), outside.join("sentinel.txt")),
            "dangling" => assert_eq!(fs::read_link(leaf).unwrap(), outside.join("absent.txt")),
            _ => unreachable!(),
        }
    }
}

#[test]
fn archive_collision_after_preview_requires_fresh_receipt() {
    let env = TestEnv::new();
    let engine = env.engine();
    write_file(env.ws.path(), "a.txt", "baseline");
    engine.begin_session().unwrap();
    write_file(env.ws.path(), "a.txt", "changed");
    write_file(env.ws.path(), "new.txt", "new");
    let (_, stale) = engine.preview_rewind(None).unwrap();
    fs::create_dir_all(engine.rewound_dir()).unwrap();
    let old = engine.rewound_dir().join("new.txt");
    fs::write(&old, b"prior").unwrap();
    assert!(matches!(
        engine.confirm_rewind(None, &stale, deadline()),
        Err(SnapshotError::StalePlan)
    ));
    assert_eq!(fs::read(env.ws.path().join("a.txt")).unwrap(), b"changed");
    assert_eq!(fs::read(env.ws.path().join("new.txt")).unwrap(), b"new");
    assert_eq!(fs::read(&old).unwrap(), b"prior");
    assert!(!engine.rewound_dir().join("new.txt.1").exists());

    let (_, fresh) = engine.preview_rewind(None).unwrap();
    assert!(
        engine
            .confirm_rewind(None, &fresh, deadline())
            .unwrap()
            .workspace_clean
    );
    assert_eq!(fs::read(&old).unwrap(), b"prior");
    assert_eq!(
        fs::read(engine.rewound_dir().join("new.txt.1")).unwrap(),
        b"new"
    );
    assert_eq!(fs::read(env.ws.path().join("a.txt")).unwrap(), b"baseline");
}

#[test]
fn concurrent_cooperating_confirmations_keep_one_archive_copy() {
    let env = TestEnv::new();
    let a = env.engine();
    let b = env.engine();
    write_file(env.ws.path(), "keep.txt", "keep");
    a.begin_session().unwrap();
    write_file(env.ws.path(), "new.txt", "new");
    let (_, pa) = a.preview_rewind(None).unwrap();
    let (_, pb) = b.preview_rewind(None).unwrap();
    let (one, two) = std::thread::scope(|scope| {
        let first = scope.spawn(|| a.confirm_rewind(None, &pa, deadline()));
        let second = scope.spawn(|| b.confirm_rewind(None, &pb, deadline()));
        (first.join().unwrap(), second.join().unwrap())
    });
    assert!(matches!(
        (&one, &two),
        (Ok(_), Err(SnapshotError::StalePlan)) | (Err(SnapshotError::StalePlan), Ok(_))
    ));
    assert_eq!(fs::read(a.rewound_dir().join("new.txt")).unwrap(), b"new");
    assert!(!a.rewound_dir().join("new.txt.1").exists());
    assert!(!env.ws.path().join("new.txt").exists());
}

#[test]
fn planned_suffix_does_not_collide_with_another_planned_directory() {
    let env = TestEnv::new();
    let engine = env.engine();
    engine.begin_session().unwrap();
    write_file(env.ws.path(), "new.txt", "new");
    write_file(env.ws.path(), "new.txt.1/child.txt", "child");
    fs::create_dir_all(engine.rewound_dir()).unwrap();
    fs::write(engine.rewound_dir().join("new.txt"), b"prior").unwrap();
    let (_, proof) = engine.preview_rewind(None).unwrap();
    assert!(
        engine
            .confirm_rewind(None, &proof, deadline())
            .unwrap()
            .workspace_clean
    );
    assert_eq!(
        fs::read(engine.rewound_dir().join("new.txt")).unwrap(),
        b"prior"
    );
    assert_eq!(
        fs::read(engine.rewound_dir().join("new.txt.2")).unwrap(),
        b"new"
    );
    assert_eq!(
        fs::read(engine.rewound_dir().join("new.txt.1/child.txt")).unwrap(),
        b"child"
    );
}
