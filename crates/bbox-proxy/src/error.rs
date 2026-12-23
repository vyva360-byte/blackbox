// SPDX-License-Identifier: Apache-2.0
use thiserror::Error;

/// Errors returned by the BLACKBOX proxy crate.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("core error: {0}")]
    Core(#[from] bbox_core::CoreError),
    #[error("policy error: {0}")]
    Policy(#[from] bbox_policy::PolicyError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("{0}")]
    Other(String),
}
