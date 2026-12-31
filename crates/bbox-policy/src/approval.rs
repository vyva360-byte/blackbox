// SPDX-License-Identifier: Apache-2.0
//! Human approval gate backed by the shared SQLite ledger so the CLI, the MCP
//! shim and the local Web UI can coordinate across processes. Timeouts fail
//! closed (`timed_out`, no decision).

use std::sync::Arc;
use std::time::Duration;

use bbox_core::{now_ms, Approval, ApprovalKind, CoreError, Ledger, NewApproval};
use serde::{Deserialize, Serialize};

use crate::PolicyError;

/// Decision submitted for a pending approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    AllowSession,
    Deny,
}

impl ApprovalDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalDecision::AllowOnce => "allow_once",
            ApprovalDecision::AllowSession => "allow_session",
            ApprovalDecision::Deny => "deny",
        }
    }

    /// Lenient parser for CLI / API / webhook inputs.
    pub fn from_str_loose(input: &str) -> Option<Self> {
        let normalized = input.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "allow_once" | "approve_once" | "approve" | "allow" | "allow once" => {
                Some(ApprovalDecision::AllowOnce)
            }
            "allow_session" | "approve_session" | "allow session" => {
                Some(ApprovalDecision::AllowSession)
            }
            "deny" | "denied" | "block" | "deny & halt" | "deny_and_halt" => {
                Some(ApprovalDecision::Deny)
            }
            _ => None,
        }
    }

    /// Map a persisted approval row to a decision. Pending rows return `None`.
    pub fn from_approval(approval: &Approval) -> Option<Self> {
        if let Some(parsed) = approval.decision.as_deref().and_then(Self::from_str_loose) {
            return Some(parsed);
        }
        match approval.status.as_str() {
            "approved" => Some(ApprovalDecision::AllowOnce),
            "denied" | "timed_out" => Some(ApprovalDecision::Deny),
            _ => None,
        }
    }
}

/// Result of awaiting a human approval.
#[derive(Debug, Clone)]
pub struct ApprovalOutcome {
    pub approval: Approval,
    pub decision: Option<ApprovalDecision>,
    pub timed_out: bool,
}

/// Creates approval requests, waits for decisions (polling SQLite) and records
/// decisions. Cheap to clone and safe to share across tasks.
#[derive(Debug, Clone)]
pub struct ApprovalManager {
    ledger: Arc<Ledger>,
    timeout: Duration,
    poll_interval: Duration,
    fail_closed: bool,
}

impl ApprovalManager {
    /// Create a manager with the given default timeout (default poll: 50 ms).
    /// Timeouts fail closed unless changed with [`Self::with_fail_closed`].
    pub fn new(ledger: Arc<Ledger>, timeout: Duration) -> Self {
        Self {
            ledger,
            timeout,
            poll_interval: Duration::from_millis(50),
            fail_closed: true,
        }
    }

    /// Configure timeout behavior. `true` (default) denies on timeout;
    /// `false` approves once so a missing operator does not wedge the agent.
    pub fn with_fail_closed(mut self, fail_closed: bool) -> Self {
        self.fail_closed = fail_closed;
        self
    }

    /// Override the ledger polling interval used by [`ApprovalManager::wait`].
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = if poll_interval.is_zero() {
            Duration::from_millis(1)
        } else {
            poll_interval
        };
        self
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn ledger(&self) -> &Arc<Ledger> {
        &self.ledger
    }

    /// Persist a new pending approval with the default timeout.
    #[allow(clippy::too_many_arguments)]
    pub fn request(
        &self,
        session_id: &str,
        tool_name: &str,
        summary: &str,
        risk_reason: &str,
        payload_json: &str,
        rule_name: Option<&str>,
    ) -> Result<Approval, PolicyError> {
        self.request_with_timeout(
            session_id,
            tool_name,
            summary,
            risk_reason,
            payload_json,
            rule_name,
            None,
        )
    }

    /// Persist a typed plan/question gate through an explicit producer path.
    /// Tool approvals continue to default to `ApprovalKind::Tool`.
    #[allow(clippy::too_many_arguments)]
    pub fn request_typed(
        &self,
        session_id: &str,
        kind: ApprovalKind,
        tool_name: &str,
        summary: &str,
        risk_reason: &str,
        payload_json: &str,
        rule_name: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<Approval, PolicyError> {
        self.request_with_timeout_inner(
            session_id,
            kind,
            tool_name,
            summary,
            risk_reason,
            payload_json,
            rule_name,
            timeout,
        )
    }

    /// Persist a new pending approval with an optional one-off timeout.
    #[allow(clippy::too_many_arguments)]
    pub fn request_with_timeout(
        &self,
        session_id: &str,
        tool_name: &str,
        summary: &str,
        risk_reason: &str,
        payload_json: &str,
        rule_name: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<Approval, PolicyError> {
        self.request_with_timeout_inner(
            session_id,
            ApprovalKind::Tool,
            tool_name,
            summary,
            risk_reason,
            payload_json,
            rule_name,
            timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_with_timeout_inner(
        &self,
        session_id: &str,
        kind: ApprovalKind,
        tool_name: &str,
        summary: &str,
        risk_reason: &str,
        payload_json: &str,
        rule_name: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<Approval, PolicyError> {
        let ts = now_ms();
        let effective = timeout.unwrap_or(self.timeout);
        let expires_at_ms = ts.saturating_add(effective.as_millis() as i64);
        let approval = NewApproval {
            id: Ledger::new_approval_id(),
            session_id: session_id.to_string(),
            ts_ms: ts,
            expires_at_ms,
            tool_name: tool_name.to_string(),
            summary: summary.to_string(),
            risk_reason: risk_reason.to_string(),
            payload_json: payload_json.to_string(),
            rule_name: rule_name.map(|r| r.to_string()),
            kind,
        };
        Ok(self.ledger.create_approval(&approval)?)
    }

    /// Submit a decision for a pending approval.
    pub fn decide(
        &self,
        id: &str,
        decision: ApprovalDecision,
        actor: &str,
        halt_session: bool,
    ) -> Result<Approval, PolicyError> {
        Ok(self
            .ledger
            .decide_approval(id, decision.as_str(), actor, halt_session)?)
    }

    pub fn get(&self, id: &str) -> Result<Option<Approval>, PolicyError> {
        Ok(self.ledger.get_approval(id)?)
    }

    /// List pending approvals, optionally filtered by session.
    pub fn pending(&self, session_id: Option<&str>) -> Result<Vec<Approval>, PolicyError> {
        Ok(self.ledger.list_approvals(session_id, Some("pending"))?)
    }

    /// Wait until the approval is decided or its timeout expires.
    ///
    /// Polls SQLite every `poll_interval`, so decisions made by another process
    /// (Web UI, CLI, cloud bridge) are observed. On timeout the approval is
    /// marked `timed_out` and the outcome carries `decision: None`,
    /// `timed_out: true` (fail-closed).
    pub async fn wait(&self, id: &str) -> Result<ApprovalOutcome, PolicyError> {
        loop {
            let approval = match self.ledger.get_approval(id)? {
                Some(approval) => approval,
                None => {
                    return Err(PolicyError::Core(CoreError::NotFound(format!(
                        "approval {id}"
                    ))))
                }
            };
            if approval.status == "pending" {
                let now = now_ms();
                if now >= approval.expires_at_ms {
                    if self.fail_closed {
                        self.ledger.expire_approval(id, now)?;
                        let expired = self.ledger.get_approval(id)?.unwrap_or(approval);
                        return Ok(ApprovalOutcome {
                            approval: expired,
                            decision: None,
                            timed_out: true,
                        });
                    }
                    self.ledger.expire_approval_allow(id, now)?;
                    let allowed = self.ledger.get_approval(id)?.unwrap_or(approval);
                    return Ok(ApprovalOutcome {
                        decision: ApprovalDecision::from_approval(&allowed),
                        approval: allowed,
                        timed_out: false,
                    });
                }
                tokio::time::sleep(self.poll_interval).await;
                continue;
            }
            if approval.status == "timed_out" {
                return Ok(ApprovalOutcome {
                    approval,
                    decision: None,
                    timed_out: true,
                });
            }
            let decision = ApprovalDecision::from_approval(&approval);
            return Ok(ApprovalOutcome {
                approval,
                decision,
                timed_out: false,
            });
        }
    }
}
