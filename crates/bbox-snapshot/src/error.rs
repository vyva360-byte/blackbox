// SPDX-License-Identifier: Apache-2.0
use thiserror::Error;

/// Errors returned by the snapshot engine.
#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ledger error: {0}")]
    Core(#[from] bbox_core::CoreError),
    #[error("watcher error: {0}")]
    Notify(String),
    #[error("file lock error: {0}")]
    Lock(String),
    #[error("invalid snapshot request: {0}")]
    Invalid(String),
}
