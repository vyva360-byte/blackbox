// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Version reported by the binary and embedded UI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Schema version stored in ledger metadata.
pub const SCHEMA_VERSION: &str = "2";

/// Maximum serialized size of the optional human response stored with an
/// approval decision. This is a defensive bound, not a policy decision.
pub const MAX_APPROVAL_RESPONSE_BYTES: usize = 32 * 1024;

/// Trusted classification for an approval gate. Values are written by the
/// approval producer, never inferred by the browser from tool arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    Tool,
    Plan,
    Question,
}

impl ApprovalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalKind::Tool => "tool",
            ApprovalKind::Plan => "plan",
            ApprovalKind::Question => "question",
        }
    }

    pub fn is_tool(&self) -> bool {
        matches!(self, ApprovalKind::Tool)
    }

    pub fn from_str_loose(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "tool" | "tool_call" | "approval" => Some(ApprovalKind::Tool),
            "plan" | "plan_approval" | "plan_review" => Some(ApprovalKind::Plan),
            "question" | "questions" | "question_response" | "parallel_questions" => {
                Some(ApprovalKind::Question)
            }
            _ => None,
        }
    }
}

impl Default for ApprovalKind {
    fn default() -> Self {
        ApprovalKind::Tool
    }
}

/// A local BLACKBOX session identifier (e.g. `s_1a2b3c4d5e6f`).
pub type SessionId = String;

/// Action returned by policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    Redact,
    AskHuman,
    Block,
}

impl PolicyAction {
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyAction::Allow => "allow",
            PolicyAction::Redact => "redact",
            PolicyAction::AskHuman => "ask_human",
            PolicyAction::Block => "block",
        }
    }
}

impl std::fmt::Display for PolicyAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PolicyAction {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "allow" => Ok(PolicyAction::Allow),
            "redact" => Ok(PolicyAction::Redact),
            "ask_human" | "ask" | "askhuman" => Ok(PolicyAction::AskHuman),
            "block" | "deny" => Ok(PolicyAction::Block),
            other => Err(format!(
                "unknown policy action `{other}` (expected allow, redact, ask_human, or block)"
            )),
        }
    }
}

/// A recorded BLACKBOX session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub harness: String,
    pub cwd: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    /// `active`, `completed`, `failed`, or `halted`.
    pub status: String,
    pub total_tokens_in: i64,
    pub total_tokens_out: i64,
    pub total_cost_usd: f64,
    pub policy_hash: String,
}

/// A hash-chained ledger event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    pub seq: i64,
    pub session_id: String,
    pub ts_ms: i64,
    pub kind: String,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub tool_name: Option<String>,
    pub payload_json: String,
    pub redacted_count: i64,
    pub decision: String,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_usd: f64,
    pub prev_hash: String,
    pub event_hash: String,
}

/// New event to append to the ledger. Chain fields are computed by the ledger.
#[derive(Debug, Clone)]
pub struct NewEvent {
    pub session_id: String,
    pub kind: String,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub tool_name: Option<String>,
    pub payload: Value,
    pub redacted_count: i64,
    pub decision: String,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_usd: f64,
    pub ts_ms: Option<i64>,
}

impl NewEvent {
    pub fn new(session_id: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            kind: kind.into(),
            provider: None,
            model: None,
            tool_name: None,
            payload: Value::Null,
            redacted_count: 0,
            decision: "allow".to_string(),
            tokens_in: 0,
            tokens_out: 0,
            cost_usd: 0.0,
            ts_ms: None,
        }
    }

    pub fn provider(mut self, v: impl Into<String>) -> Self {
        self.provider = Some(v.into());
        self
    }

    pub fn model(mut self, v: impl Into<String>) -> Self {
        self.model = Some(v.into());
        self
    }

    pub fn tool_name(mut self, v: impl Into<String>) -> Self {
        self.tool_name = Some(v.into());
        self
    }

    pub fn payload(mut self, v: Value) -> Self {
        self.payload = v;
        self
    }

    pub fn redacted_count(mut self, n: i64) -> Self {
        self.redacted_count = n.max(0);
        self
    }

    pub fn decision(mut self, v: impl Into<String>) -> Self {
        self.decision = v.into();
        self
    }

    pub fn usage(mut self, tokens_in: i64, tokens_out: i64, cost_usd: f64) -> Self {
        self.tokens_in = tokens_in.max(0);
        self.tokens_out = tokens_out.max(0);
        self.cost_usd = cost_usd.max(0.0);
        self
    }

    pub fn ts_ms(mut self, ts_ms: i64) -> Self {
        self.ts_ms = Some(ts_ms);
        self
    }
}

/// A human-approval request persisted in SQLite so CLI, MCP shim and Web UI can
/// coordinate across processes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Approval {
    pub id: String,
    pub session_id: String,
    pub ts_ms: i64,
    pub expires_at_ms: i64,
    pub tool_name: String,
    pub summary: String,
    pub risk_reason: String,
    pub payload_json: String,
    pub rule_name: Option<String>,
    /// `pending`, `approved`, `denied`, or `timed_out`.
    pub status: String,
    /// `allow_once`, `allow_session`, or `deny` once decided.
    pub decision: Option<String>,
    pub decided_by: Option<String>,
    pub decided_at_ms: Option<i64>,
    /// Trusted approval category written by the producer.
    #[serde(default)]
    pub kind: ApprovalKind,
    /// Optional structured human response (answers / accept-reject feedback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_json: Option<String>,
}

impl Approval {
    pub fn is_pending(&self) -> bool {
        self.status == "pending"
    }
}

/// New approval to persist.
#[derive(Debug, Clone)]
pub struct NewApproval {
    pub id: String,
    pub session_id: String,
    pub ts_ms: i64,
    pub expires_at_ms: i64,
    pub tool_name: String,
    pub summary: String,
    pub risk_reason: String,
    pub payload_json: String,
    pub rule_name: Option<String>,
    /// Trusted classification; defaults to a tool gate.
    pub kind: ApprovalKind,
}

/// Result of verifying a session's hash chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainStatus {
    pub session_id: String,
    pub valid: bool,
    pub events: i64,
    pub head_hash: String,
    pub error: Option<String>,
}

/// A tracked file in a snapshot session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileSnapshot {
    pub session_id: String,
    pub path: String,
    /// `present` or `absent` (for files created during the session).
    pub state_before: String,
    pub sha256_before: Option<String>,
    pub mode_before: Option<i64>,
    pub state_after: Option<String>,
    pub sha256_after: Option<String>,
    pub captured_at: i64,
}

/// A point-in-time version of a file captured during a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileVersion {
    pub session_id: String,
    pub path: String,
    pub ts_ms: i64,
    /// `present`, `absent`, or `baseline`.
    pub state: String,
    pub sha256: Option<String>,
    pub mode: Option<i64>,
}

/// Cost estimate for one LLM call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostBreakdown {
    pub provider: String,
    pub model: String,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub input_usd: f64,
    pub output_usd: f64,
    pub total_usd: f64,
    pub matched_pricing: bool,
}

/// Where token counts came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageSource {
    Provider,
    Estimated,
    Mixed,
    None,
}

impl UsageSource {
    pub fn as_str(self) -> &'static str {
        match self {
            UsageSource::Provider => "provider",
            UsageSource::Estimated => "estimated",
            UsageSource::Mixed => "mixed",
            UsageSource::None => "none",
        }
    }
}
