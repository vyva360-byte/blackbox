// SPDX-License-Identifier: Apache-2.0
use std::path::PathBuf;

use crate::error::Result;

/// Resolve the BLACKBOX home directory.
///
/// Order: `BBOX_HOME` env var, then `$HOME/.blackbox` (POSIX), then
/// `%USERPROFILE%\.blackbox` (Windows), then `.blackbox` in the current directory.
pub fn bbox_home() -> PathBuf {
    if let Ok(value) = std::env::var("BBOX_HOME") {
        if !value.trim().is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".blackbox");
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.is_empty() {
            return PathBuf::from(profile).join(".blackbox");
        }
    }
    PathBuf::from(".blackbox")
}

/// Ensure the BLACKBOX home directory exists and return it.
pub fn ensure_home() -> Result<PathBuf> {
    let home = bbox_home();
    std::fs::create_dir_all(&home)?;
    Ok(home)
}

/// Path to the SQLite ledger: `<home>/ledger.db`.
pub fn ledger_path() -> PathBuf {
    bbox_home().join("ledger.db")
}

/// Content-addressed blob store: `<home>/blobs/`.
pub fn blobs_dir() -> PathBuf {
    bbox_home().join("blobs")
}

/// Recoverable trash for rewound files: `<home>/rewound/`.
pub fn rewound_dir() -> PathBuf {
    bbox_home().join("rewound")
}

/// Per-session artifacts (policy snapshot, etc.): `<home>/sessions/`.
pub fn sessions_dir() -> PathBuf {
    bbox_home().join("sessions")
}
