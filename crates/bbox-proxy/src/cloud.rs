// SPDX-License-Identifier: Apache-2.0
//! Optional cloud approval bridge.
//!
//! Enabled only when both `BBOX_CLOUD_URL` and `BBOX_CLOUD_TOKEN` are set.
//! Dispatches a pending local approval to the BLACKBOX Cloud Control Plane
//! (`POST /v1/approvals/request`), long-polls `GET /v1/approvals/:id/wait`, and
//! records any remote decision back into the local SQLite ledger.

use std::sync::Arc;
use std::time::Duration;

use bbox_core::{now_ms, Approval, Ledger};
use serde_json::{json, Value};

pub mod archive;
pub mod contract;
pub mod v2;

pub use archive::{
    ArchiveEnvelope, ArchiveIntegrity, ArchiveKey, ARCHIVE_ALGORITHM, ARCHIVE_KEY_ENV,
    ARCHIVE_PLAINTEXT_SCHEMA, ARCHIVE_SCHEMA,
};
pub use v2::{
    build_sync_request, build_sync_request_with_source_export, events_digest, load_source_export,
    policy_signing_payload, receipt_payload, sync_idempotency_key, ArchiveUploadInfo,
    ArchiveUploadResponse, CloudError, CloudReceipt, CloudV2Client, CloudV2Config, PinnedPublicKey,
    PolicyEnvelope, ReceiptExpectation, ReconcileArchive, ReconcileResponse,
    SourceExportAttestation, SyncIntegrity, SyncRequest, SyncResponse, SyncSession, SyncSummary,
    VerifiedPolicy, CLOUD_ORG_ENV, DEFAULT_MAX_RETRIES, DEFAULT_TIMEOUT_MS, POLICY_PUBLIC_KEY_ENV,
    POLICY_SCHEMA, RECEIPT_SCHEMA, SOURCE_EXPORT_SCHEMA, SYNC_SCHEMA,
};

/// Cloud control plane connection settings.
#[derive(Debug, Clone)]
pub struct CloudConfig {
    pub base_url: String,
    pub token: String,
}

impl CloudConfig {
    /// Read `BBOX_CLOUD_URL` + `BBOX_CLOUD_TOKEN` from the environment.
    /// Returns `None` unless both are non-empty.
    pub fn from_env() -> Option<Self> {
        let base_url = std::env::var("BBOX_CLOUD_URL").ok()?.trim().to_string();
        let token = std::env::var("BBOX_CLOUD_TOKEN").ok()?.trim().to_string();
        if base_url.is_empty() || token.is_empty() {
            return None;
        }
        Some(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
        })
    }
}

/// Read `BBOX_CLOUD_URL` + `BBOX_CLOUD_TOKEN` from the environment.
/// Returns `None` unless both are non-empty.
pub fn from_env() -> Option<CloudConfig> {
    CloudConfig::from_env()
}

/// Validated remote approval state. The cloud response is untrusted input:
/// never let a contradictory status/decision pair turn a denial into an allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteApprovalDecision {
    pub status: String,
    pub decision: String,
    pub actor: String,
    pub halt: bool,
}

/// Validate a cloud approval wait response against the exact local approval.
/// A timeout is represented as status=timed_out/decision=deny and applied
/// through the local fail-open/fail-closed policy, not as an explicit denial.
pub fn validate_remote_approval(
    approval: &Approval,
    state: &Value,
) -> Option<RemoteApprovalDecision> {
    let id = state.get("id").and_then(Value::as_str)?;
    let session_id = state.get("session_id").and_then(Value::as_str)?;
    let expires_at = state.get("expires_at_ms").and_then(Value::as_i64)?;
    if id != approval.id
        || session_id != approval.session_id
        || expires_at != approval.expires_at_ms
    {
        return None;
    }
    let status = state.get("status").and_then(Value::as_str)?;
    let raw_decision = state.get("decision").and_then(Value::as_str);
    let actor = state
        .get("decided_by")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(if status == "timed_out" {
            "timeout"
        } else {
            "blackbox-cloud"
        });
    let decision = match (status, raw_decision) {
        ("approved", Some("allow_once" | "allow_session")) => raw_decision?,
        ("approved", None) => "allow_once",
        ("denied", Some("deny")) => "deny",
        ("denied", None) => "deny",
        ("timed_out", Some("deny")) => "deny",
        ("timed_out", None) => "deny",
        _ => return None,
    };
    let halt = state.get("halt").and_then(Value::as_bool).unwrap_or(false);
    Some(RemoteApprovalDecision {
        status: status.to_string(),
        decision: decision.to_string(),
        actor: actor.to_string(),
        halt: halt && status == "denied" && decision == "deny",
    })
}

/// Apply an already-validated remote decision to the local ledger.
pub fn apply_remote_approval(
    ledger: &Ledger,
    approval: &Approval,
    remote: &RemoteApprovalDecision,
    fail_closed: bool,
) -> bool {
    if remote.status == "timed_out" {
        let now = now_ms();
        if fail_closed {
            let _ = ledger.expire_approval(&approval.id, now);
            return ledger
                .get_approval(&approval.id)
                .ok()
                .flatten()
                .map(|a| a.status == "timed_out" && a.decision.as_deref() == Some("deny"))
                .unwrap_or(false);
        }
        let _ = ledger.expire_approval_allow(&approval.id, now);
        return ledger
            .get_approval(&approval.id)
            .ok()
            .flatten()
            .map(|a| a.status == "approved" && a.decision.as_deref() == Some("allow_once"))
            .unwrap_or(false);
    }
    ledger
        .decide_approval(
            &approval.id,
            &remote.decision,
            &format!("cloud:{}", remote.actor),
            remote.halt,
        )
        .is_ok()
}

fn urlencoding_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Dispatch an approval to the cloud control plane and mirror the remote
/// decision into the local ledger. Best-effort transport errors are swallowed;
/// local ApprovalManager remains authoritative for timeout semantics.
pub async fn dispatch_approval(
    cfg: CloudConfig,
    approval: Approval,
    ledger: Arc<Ledger>,
    fail_closed: bool,
) {
    if approval.status != "pending" || approval.expires_at_ms <= now_ms() + 500 {
        return;
    }
    // Re-check the ledger: a local UI/CLI decision may already exist even if the
    // caller passed a stale snapshot.
    match ledger.get_approval(&approval.id) {
        Ok(Some(local)) if local.status != "pending" => return,
        Ok(None) => return,
        _ => {}
    }
    let client = match reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(35))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };

    let request_body = json!({
        "approval_id": approval.id,
        "session_id": approval.session_id,
        "tool_name": approval.tool_name,
        "rule_name": approval.rule_name,
        "summary": approval.summary,
        "payload_json": approval.payload_json,
        "risk_reason": approval.risk_reason,
        "expires_at_ms": approval.expires_at_ms,
        "requested_by": "blackbox-cli"
    });
    let request_text = match serde_json::to_string(&request_body) {
        Ok(t) => t,
        Err(_) => return,
    };

    let response = match client
        .post(format!("{}/v1/approvals/request", cfg.base_url))
        .bearer_auth(&cfg.token)
        .header("content-type", "application/json")
        .body(request_text)
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return,
    };
    let status = response.status();
    if status == reqwest::StatusCode::CONFLICT {
        // The cloud already knows this approval id; continue to long-poll it.
    } else if !status.is_success() {
        return;
    }
    let created: Value = match response.text().await {
        Ok(text) => serde_json::from_str(&text).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    let cloud_id = created
        .get("id")
        .and_then(Value::as_str)
        .map(|s| s.to_string())
        .unwrap_or_else(|| approval.id.clone());

    loop {
        // Stop if decided locally or expired.
        match ledger.get_approval(&approval.id) {
            Ok(Some(local)) if local.status != "pending" => return,
            Ok(None) => return,
            _ => {}
        }
        if now_ms() > approval.expires_at_ms.saturating_add(2_000) {
            return;
        }

        let wait_url = format!(
            "{}/v1/approvals/{}/wait?timeout_ms=25000&session_id={}",
            cfg.base_url,
            cloud_id,
            urlencoding_encode(&approval.session_id)
        );
        let wait_response = match client.get(&wait_url).bearer_auth(&cfg.token).send().await {
            Ok(r) => r,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        let wait_status = wait_response.status();
        if matches!(
            wait_status,
            reqwest::StatusCode::UNAUTHORIZED
                | reqwest::StatusCode::FORBIDDEN
                | reqwest::StatusCode::NOT_FOUND
        ) {
            return;
        }
        if !wait_status.is_success() {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        let state: Value = match wait_response.text().await {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            },
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        let state_status = state
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        if matches!(state_status, "approved" | "denied" | "timed_out") {
            let Some(remote) = validate_remote_approval(&approval, &state) else {
                // Fail closed locally: ignore a mismatched id/session/expiry or a
                // contradictory status/decision instead of recording an approval.
                return;
            };
            let _ = apply_remote_approval(ledger.as_ref(), &approval, &remote, fail_closed);
            return;
        }
        // Pending after long-poll window: loop and check local state again.
    }
}
