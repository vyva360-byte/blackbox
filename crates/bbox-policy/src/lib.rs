// SPDX-License-Identifier: Apache-2.0
//! BLACKBOX policy firewall: `blackbox.yaml` presets, rule evaluation, DLP
//! secret redaction, spend/loop circuit breakers and the human approval gate.

pub mod approval;
pub mod dlp;
pub mod engine;
pub mod loop_breaker;
pub mod presets;
pub mod testing;

use thiserror::Error;

/// Errors returned by the policy crate.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML error: {0}")]
    Yaml(String),
    #[error("invalid policy: {0}")]
    Invalid(String),
    #[error("core error: {0}")]
    Core(#[from] bbox_core::CoreError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub use approval::{ApprovalDecision, ApprovalManager, ApprovalOutcome};
pub use bbox_core::PolicyAction;
pub use dlp::{shannon_entropy, Redaction, SecretRedactor};
pub use engine::{
    ApprovalConfig, BudgetConfig, BudgetStatus, DlpConfig, EvaluatedCall, LoopBreakerConfig,
    PolicyConfig, PolicyEngine, Rule, RuleDecision,
};
pub use loop_breaker::{LoopBreaker, LoopStatus};
pub use presets::{preset_yaml, BALANCED_YAML, OBSERVE_YAML, STRICT_YAML};
pub use testing::{run_fixture, Fixture, FixtureCall, FixtureCallResult, FixtureReport};
