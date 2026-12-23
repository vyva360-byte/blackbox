// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;

use bbox_core::{now_ms, Ledger};
use bbox_snapshot::{SnapshotConfig, SnapshotEngine};
use tempfile::TempDir;

pub struct TestEnv {
    pub home: TempDir,
    pub ws: TempDir,
    pub ledger: Arc<Ledger>,
    pub session_id: String,
}

impl TestEnv {
    pub fn new() -> Self {
        let home = tempfile::tempdir().expect("home tempdir");
        let ws = tempfile::tempdir().expect("workspace tempdir");
        let ledger = Arc::new(Ledger::open(home.path()).expect("ledger"));
        let session_id = "s_test".to_string();
        ledger
            .create_session(
                &session_id,
                "mock-agent",
                &ws.path().to_string_lossy(),
                "policy-hash",
                Some(now_ms()),
            )
            .expect("session");
        Self {
            home,
            ws,
            ledger,
            session_id,
        }
    }

    pub fn engine(&self) -> SnapshotEngine {
        SnapshotEngine::open(
            self.home.path(),
            self.ws.path(),
            self.ledger.clone(),
            &self.session_id,
        )
        .expect("engine")
    }

    pub fn engine_with(&self, config: SnapshotConfig) -> SnapshotEngine {
        SnapshotEngine::new(
            self.home.path(),
            self.ws.path(),
            self.ledger.clone(),
            &self.session_id,
            config,
        )
        .expect("engine")
    }
}

pub fn write_file(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(&path, text).expect("write file");
}

pub fn write_bytes(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(&path, bytes).expect("write bytes");
}

pub fn sha_of(root: &Path, rel: &str) -> String {
    bbox_core::sha256_file(&root.join(rel)).expect("hash file")
}
