// SPDX-License-Identifier: Apache-2.0
//! BLACKBOX shadow filesystem snapshot engine.
//!
//! Records a content-addressed baseline of the workspace, tracks changes over a
//! session, produces unified diffs and restores the workspace atomically with
//! `rewind` (moving newly created files to a recoverable trash folder).

pub mod diff;
pub mod engine;
pub mod error;
pub mod retry;
pub mod scan;
pub mod types;

pub use engine::{SnapshotConfig, SnapshotEngine, WatcherHandle};
pub use error::SnapshotError;
pub use retry::{is_transient_io_error, retry_io, DEFAULT_FS_ATTEMPTS};
pub use types::{
    BaselineReport, DiffFile, DiffStats, RefreshReport, RewindAction, RewindReport, SessionDiff,
};
