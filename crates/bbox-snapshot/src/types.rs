// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};

/// One action taken (or planned during a dry-run) by [`crate::SnapshotEngine::rewind`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewindAction {
    pub path: String,
    /// `restore`, `recreate`, `trash`, or `unchanged`.
    pub action: String,
    pub detail: Option<String>,
}

/// Result of a rewind (or dry-run rewind) operation.
///
/// `restored` counts modified files put back to their target content,
/// `recreated` counts missing target files recreated from blobs, `trashed`
/// counts newly-created files moved to the recoverable trash folder, and
/// `unchanged` counts tracked paths that already matched the target state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewindReport {
    pub session_id: String,
    pub dry_run: bool,
    pub step: Option<i64>,
    pub restored: usize,
    pub recreated: usize,
    pub trashed: usize,
    pub unchanged: usize,
    pub duration_ms: u64,
    pub actions: Vec<RewindAction>,
    pub workspace_clean: bool,
}

/// One file entry in a [`SessionDiff`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffFile {
    pub path: String,
    /// `modified`, `created`, or `deleted`.
    pub status: String,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub binary: bool,
    pub unified: String,
    pub additions: usize,
    pub deletions: usize,
}

/// Aggregate diff counters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DiffStats {
    pub modified: usize,
    pub created: usize,
    pub deleted: usize,
    pub additions: usize,
    pub deletions: usize,
}

/// Difference between the current workspace and the session baseline (or a step).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionDiff {
    pub session_id: String,
    pub workspace_root: String,
    pub modified: Vec<DiffFile>,
    pub created: Vec<DiffFile>,
    pub deleted: Vec<DiffFile>,
    pub unified: String,
    pub stats: DiffStats,
}

/// Summary returned by [`crate::SnapshotEngine::refresh`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RefreshReport {
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    pub unchanged: usize,
}

/// Summary returned by [`crate::SnapshotEngine::begin_session`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BaselineReport {
    pub tracked_files: usize,
    pub blobs_stored: usize,
    pub skipped_large: usize,
    pub duration_ms: u64,
}
