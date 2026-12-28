// SPDX-License-Identifier: Apache-2.0
//! Strict BLACKBOX cloud v2 client: signed policy fetch, verified session sync,
//! encrypted archive upload, and reconciliation.
//!
//! There is intentionally **no legacy unverified path**. Every sync and archive
//! request is HMAC-SHA256 authenticated with the API token, carries a stable
//! idempotency key, and requires an Ed25519-signed server receipt whose fields
//! are checked against the exact local request. Receipt verification is pinned
//! to `BBOX_CLOUD_POLICY_PUBLIC_KEY` (or an explicit CLI `--public-key`), never
//! to a key supplied only by the response.
//!
//! Wire authentication (all hex HMAC-SHA256, timestamp is UNIX seconds):
//! * sync: `signature = HMAC(token, "{timestamp}.{rawBody}")`
//! * archive: `signature = HMAC(token, "{timestamp}.{idempotency_key}.{rawBody}")`
//! * GET: `signature = HMAC(token, "{timestamp}.")`
//!
//! The archive encryption key is read only from `BBOX_CLOUD_ARCHIVE_KEY` and is
//! never transmitted; the cloud sees `key_id = sha256(raw AES key)`.

use std::path::Path;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bbox_core::{sha256_hex, ChainStatus, EventRecord, Ledger, Session, SessionStats};
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

use super::archive::{ArchiveEnvelope, ArchiveIntegrity, ARCHIVE_ALGORITHM, ARCHIVE_SCHEMA};

pub const SYNC_SCHEMA: &str = "blackbox.sync.v2";
pub const RECEIPT_SCHEMA: &str = "blackbox.cloud.receipt.v1";
pub const POLICY_SCHEMA: &str = "blackbox.policy.v1";
pub const SOURCE_EXPORT_SCHEMA: &str = "blackbox.session.v1";
pub const POLICY_PUBLIC_KEY_ENV: &str = "BBOX_CLOUD_POLICY_PUBLIC_KEY";
pub const CLOUD_ORG_ENV: &str = "BBOX_CLOUD_ORG_ID";
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_RETRIES: u32 = 3;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CloudError {
    #[error("cloud configuration error: {0}")]
    Config(String),
    #[error("cloud HTTP error: {0}")]
    Http(String),
    #[error("invalid cloud response: {0}")]
    InvalidResponse(String),
    #[error("cloud verification failed: {0}")]
    Verification(String),
    #[error("cloud cryptography error: {0}")]
    Crypto(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("core error: {0}")]
    Core(#[from] bbox_core::CoreError),
}

pub type CloudResult<T> = Result<T, CloudError>;

/// A pinned raw Ed25519 public key. `key_id = sha256(raw_public_key)`.
#[derive(Clone)]
pub struct PinnedPublicKey {
    pub key_id: String,
    pub public_key_base64: String,
    verifying_key: VerifyingKey,
}

impl std::fmt::Debug for PinnedPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedPublicKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl PinnedPublicKey {
    pub fn from_base64(value: &str) -> CloudResult<Self> {
        let value = value.trim();
        if value.is_empty() {
            return Err(CloudError::Config(format!(
                "{POLICY_PUBLIC_KEY_ENV} or --public-key is required"
            )));
        }
        let raw = decode_base64(value).map_err(|_| {
            CloudError::Config("Ed25519 public key must be base64 (32 bytes)".to_string())
        })?;
        let raw: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            CloudError::Config("Ed25519 public key must decode to exactly 32 bytes".to_string())
        })?;
        let verifying_key = VerifyingKey::from_bytes(&raw)
            .map_err(|_| CloudError::Config("invalid Ed25519 public key".to_string()))?;
        Ok(Self {
            key_id: sha256_hex(&raw),
            public_key_base64: BASE64.encode(raw),
            verifying_key,
        })
    }

    pub fn from_env(override_value: Option<&str>) -> CloudResult<Self> {
        if let Some(value) = override_value {
            return Self::from_base64(value);
        }
        let value = std::env::var(POLICY_PUBLIC_KEY_ENV).map_err(|_| {
            CloudError::Config(format!(
                "{POLICY_PUBLIC_KEY_ENV} or --public-key is required for cloud v2"
            ))
        })?;
        Self::from_base64(&value)
    }

    pub fn verify(&self, payload: &[u8], signature_base64: &str) -> CloudResult<()> {
        let signature_bytes = decode_base64(signature_base64)
            .map_err(|_| CloudError::Verification("signature is not valid base64".to_string()))?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| CloudError::Verification("invalid Ed25519 signature".to_string()))?;
        self.verifying_key
            .verify_strict(payload, &signature)
            .map_err(|_| CloudError::Verification("Ed25519 signature mismatch".to_string()))
    }
}

/// Strict v2 cloud settings. The API token and archive key are deliberately
/// write-only: they never appear in serialized output or debug logs.
#[derive(Clone)]
pub struct CloudV2Config {
    pub base_url: String,
    pub token: String,
    pub pinned_public_key: PinnedPublicKey,
    pub org_id: Option<String>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_retries: u32,
    pub retry_base_delay: Duration,
    pub retry_max_delay: Duration,
}

impl std::fmt::Debug for CloudV2Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudV2Config")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .field("pinned_public_key", &self.pinned_public_key)
            .field("org_id", &self.org_id)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_retries", &self.max_retries)
            .finish_non_exhaustive()
    }
}

impl CloudV2Config {
    pub fn from_env(public_key_override: Option<&str>) -> CloudResult<Self> {
        let base_url = std::env::var("BBOX_CLOUD_URL")
            .map_err(|_| CloudError::Config("BBOX_CLOUD_URL is required".to_string()))?;
        let token = std::env::var("BBOX_CLOUD_TOKEN")
            .map_err(|_| CloudError::Config("BBOX_CLOUD_TOKEN is required".to_string()))?;
        let org_id = std::env::var(CLOUD_ORG_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let timeout_ms = std::env::var("BBOX_CLOUD_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_TIMEOUT_MS)
            .clamp(250, 120_000);
        let max_retries = std::env::var("BBOX_CLOUD_MAX_RETRIES")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_MAX_RETRIES)
            .min(8);
        Self::new(
            &base_url,
            &token,
            PinnedPublicKey::from_env(public_key_override)?,
            org_id,
            Duration::from_millis(timeout_ms),
            max_retries,
        )
    }

    pub fn new(
        base_url: &str,
        token: &str,
        pinned_public_key: PinnedPublicKey,
        org_id: Option<String>,
        timeout: Duration,
        max_retries: u32,
    ) -> CloudResult<Self> {
        let base_url = base_url.trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(CloudError::Config("BBOX_CLOUD_URL is empty".to_string()));
        }
        if token.trim().is_empty() {
            return Err(CloudError::Config("BBOX_CLOUD_TOKEN is empty".to_string()));
        }
        let parsed = reqwest::Url::parse(&base_url)
            .map_err(|_| CloudError::Config("BBOX_CLOUD_URL is not a valid URL".to_string()))?;
        ensure_secure_or_loopback(&parsed)?;
        Ok(Self {
            base_url,
            token: token.to_string(),
            pinned_public_key,
            org_id,
            connect_timeout: Duration::from_secs(5).min(timeout),
            request_timeout: timeout,
            max_retries: max_retries.min(8),
            retry_base_delay: Duration::from_millis(100),
            retry_max_delay: Duration::from_millis(2_000),
        })
    }

    /// Override retry delay (tests use this to keep the suite fast).
    pub fn with_retry_delays(mut self, base: Duration, max: Duration) -> Self {
        self.retry_base_delay = base;
        self.retry_max_delay = max;
        self
    }

    /// Require the tenant binding used for every sync/archive/reconcile
    /// receipt. Without it a receipt from another org signed by the same key
    /// could be accepted, so strict operations fail closed.
    pub fn require_org_id(&self) -> CloudResult<&str> {
        self.org_id.as_deref().ok_or_else(|| {
            CloudError::Config(format!(
                "{CLOUD_ORG_ENV} is required for cloud sync/archive/reconcile"
            ))
        })
    }
}

pub(super) fn urlencoding(value: &str) -> String {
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

fn ensure_secure_or_loopback(url: &reqwest::Url) -> CloudResult<()> {
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "::1"));
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err(CloudError::Config(format!(
            "cloud URL must use https (http is allowed only for loopback): {url}"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CloudError::Config(
            "cloud URL must not contain embedded credentials".to_string(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEnvelope {
    pub org_id: String,
    pub version: u64,
    /// Exact signed UTF-8 policy payload.
    pub yaml: String,
    pub sha256: String,
    pub signature: String,
    pub public_key: String,
    pub algorithm: String,
    pub created_at: u64,
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedPolicy {
    pub envelope: PolicyEnvelope,
    pub key_id: String,
    pub payload_sha256: String,
    pub policy_json: Option<Value>,
}

/// Canonical signed policy envelope. The signature covers schema, org, version,
/// creation time, signing-key id, YAML digest, and exact YAML bytes.
pub fn policy_signing_payload(
    schema: &str,
    org_id: &str,
    version: u64,
    created_at: u64,
    key_id: &str,
    yaml_sha256: &str,
    yaml: &str,
) -> String {
    [
        schema,
        org_id,
        &version.to_string(),
        &created_at.to_string(),
        key_id,
        yaml_sha256,
        yaml,
    ]
    .join("\n")
}

impl PolicyEnvelope {
    /// Verify the signed policy envelope: YAML hash, version/freshness metadata,
    /// pinned org key, and key id all authenticate together.
    pub fn verify(&self, pinned: &PinnedPublicKey) -> CloudResult<VerifiedPolicy> {
        if self.algorithm != "ed25519" {
            return Err(CloudError::Verification(format!(
                "unsupported policy signature algorithm `{}`",
                self.algorithm
            )));
        }
        let schema = self.schema.as_deref().ok_or_else(|| {
            CloudError::Verification("policy response is missing schema".to_string())
        })?;
        if schema != POLICY_SCHEMA {
            return Err(CloudError::Verification(format!(
                "unsupported policy schema `{schema}`"
            )));
        }
        let declared_key_id = self.key_id.as_deref().ok_or_else(|| {
            CloudError::Verification("policy response is missing key_id".to_string())
        })?;
        let public_key_bytes = decode_base64(&self.public_key)?;
        let key_id = sha256_hex(&public_key_bytes);
        if declared_key_id != key_id {
            return Err(CloudError::Verification(
                "policy key_id does not match its public key".to_string(),
            ));
        }
        verify_key_binding(pinned, &self.public_key, &key_id)?;
        let payload_sha256 = sha256_hex(self.yaml.as_bytes());
        if !constant_time_str_eq(&payload_sha256, &self.sha256) {
            return Err(CloudError::Verification(
                "policy SHA-256 does not match the YAML payload".to_string(),
            ));
        }
        let signed = policy_signing_payload(
            schema,
            &self.org_id,
            self.version,
            self.created_at,
            &key_id,
            &self.sha256,
            &self.yaml,
        );
        pinned.verify(signed.as_bytes(), &self.signature)?;
        Ok(VerifiedPolicy {
            envelope: self.clone(),
            key_id,
            payload_sha256,
            // Policy bundles are YAML, not JSON. Keep this optional for
            // compatibility with the CLI's JSON report; `yaml` is authoritative.
            policy_json: serde_json::from_str::<Value>(&self.yaml).ok(),
        })
    }
}

fn parse_policy_response(body: &[u8], pinned: &PinnedPublicKey) -> CloudResult<VerifiedPolicy> {
    let envelope: PolicyEnvelope = serde_json::from_slice(body).map_err(|e| {
        CloudError::InvalidResponse(format!(
            "policy response must contain org_id, version, yaml, sha256, signature, public_key, algorithm, created_at, schema and key_id: {e}"
        ))
    })?;
    envelope.verify(pinned)
}

// ---------------------------------------------------------------------------
// Sync wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncSession {
    pub id: String,
    pub harness: String,
    pub cwd: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub status: String,
    pub total_tokens_in: i64,
    pub total_tokens_out: i64,
    pub total_cost_usd: f64,
    pub policy_hash: String,
    pub redacted_count: i64,
    pub chain_valid: bool,
    pub chain_head: String,
}

/// Small audit summary. It must never contain raw events or payloads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncSummary {
    pub events_count: i64,
    pub llm_calls: i64,
    pub tool_calls: i64,
    pub redacted_count: i64,
    pub chain_valid: bool,
    pub chain_head: String,
    pub policy_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExportAttestation {
    pub schema: String,
    pub digest: String,
    pub digest_basis: String,
    pub events_digest: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceExportDigestBody {
    pub schema: String,
    pub generated_at_ms: i64,
    pub session: Session,
    pub events_count: i64,
    pub llm_calls: i64,
    pub tool_calls: i64,
    pub redacted_count: i64,
    pub chain: ChainStatus,
}

fn parse_source_export_digest_body(digest_basis: &str) -> CloudResult<SourceExportDigestBody> {
    let body: SourceExportDigestBody = serde_json::from_str(digest_basis).map_err(|e| {
        CloudError::Verification(format!("source export digest_basis is invalid: {e}"))
    })?;
    if body.schema != SOURCE_EXPORT_SCHEMA {
        return Err(CloudError::Verification(
            "source export digest_basis has the wrong schema".to_string(),
        ));
    }
    Ok(body)
}

fn verify_source_export_binding(
    source: &SourceExportAttestation,
    stats: &SessionStats,
    events: &[EventRecord],
) -> CloudResult<()> {
    if source.schema != SOURCE_EXPORT_SCHEMA {
        return Err(CloudError::Verification(
            "source export schema must be blackbox.session.v1".to_string(),
        ));
    }
    if !is_hex_64(&source.digest) || !is_hex_64(&source.events_digest) {
        return Err(CloudError::Verification(
            "source export digest and events_digest must be 64 lowercase hex characters"
                .to_string(),
        ));
    }
    let digest = sha256_hex(source.digest_basis.as_bytes());
    if !constant_time_str_eq(&digest, &source.digest) {
        return Err(CloudError::Verification(
            "source export digest does not match digest_basis".to_string(),
        ));
    }
    let body = parse_source_export_digest_body(&source.digest_basis)?;
    if body.generated_at_ms < 0 {
        return Err(CloudError::Verification(
            "source export generated_at_ms must be non-negative".to_string(),
        ));
    }
    if &body.session != stats.session {
        return Err(CloudError::Verification(
            "source export session does not match the local session".to_string(),
        ));
    }
    if body.events_count != stats.events_count
        || body.llm_calls != stats.llm_calls
        || body.tool_calls != stats.tool_calls
        || body.redacted_count != stats.redacted_count
    {
        return Err(CloudError::Verification(
            "source export summary does not match the local session".to_string(),
        ));
    }
    if &body.chain != &stats.chain || !stats.chain.valid {
        return Err(CloudError::Verification(
            "source export chain does not match the verified local chain".to_string(),
        ));
    }
    if source.events_digest != events_digest(events) {
        return Err(CloudError::Verification(
            "source export events_digest does not match the exported events".to_string(),
        ));
    }
    Ok(())
}

/// Parse and verify a `blackbox.session.v1` export produced with
/// `bbox export --include-events`. The exact digest_basis string from the file
/// is preserved; it is never re-serialized.
pub fn load_source_export(
    path: &Path,
    ledger: &Ledger,
    session_id: &str,
) -> CloudResult<SourceExportAttestation> {
    let bytes = std::fs::read(path).map_err(|e| {
        CloudError::Io(std::io::Error::new(
            e.kind(),
            format!("cannot read source export {}: {e}", path.display()),
        ))
    })?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| CloudError::Verification(format!("source export is not valid JSON: {e}")))?;
    let object = value.as_object().ok_or_else(|| {
        CloudError::Verification("source export must be a JSON object".to_string())
    })?;
    if object.get("schema").and_then(Value::as_str) != Some(SOURCE_EXPORT_SCHEMA) {
        return Err(CloudError::Verification(
            "source export schema must be blackbox.session.v1".to_string(),
        ));
    }
    let digest_basis = object
        .get("digest_basis")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CloudError::Verification("source export is missing digest_basis".to_string())
        })?
        .to_string();
    let digest = object
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| CloudError::Verification("source export is missing digest".to_string()))?
        .to_string();
    let events_digest = object
        .get("events_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CloudError::Verification(
                "source export is missing events_digest; rerun `bbox export --include-events`"
                    .to_string(),
            )
        })?
        .to_string();
    let events_value = object.get("events").ok_or_else(|| {
        CloudError::Verification(
            "source export is missing events; rerun `bbox export --include-events`".to_string(),
        )
    })?;
    let export_events: Vec<EventRecord> = serde_json::from_value(events_value.clone())
        .map_err(|e| CloudError::Verification(format!("source export events are invalid: {e}")))?;
    let expected_digest = sha256_hex(digest_basis.as_bytes());
    if !constant_time_str_eq(&expected_digest, &digest) {
        return Err(CloudError::Verification(
            "source export digest does not match digest_basis".to_string(),
        ));
    }
    let mut expected_body = value.clone();
    let expected_object = expected_body.as_object_mut().ok_or_else(|| {
        CloudError::Verification("source export must be a JSON object".to_string())
    })?;
    expected_object.remove("digest_basis");
    expected_object.remove("digest");
    expected_object.remove("events");
    expected_object.remove("events_digest");
    let basis_value: Value = serde_json::from_str(&digest_basis).map_err(|e| {
        CloudError::Verification(format!("source export digest_basis is invalid: {e}"))
    })?;
    if basis_value != expected_body {
        return Err(CloudError::Verification(
            "source export digest_basis does not match the export body".to_string(),
        ));
    }
    let stats = ledger.session_stats(session_id)?;
    let ledger_events = ledger.list_events(session_id, None)?;
    if export_events != ledger_events {
        return Err(CloudError::Verification(
            "source export events do not match the local ledger".to_string(),
        ));
    }
    let attestation = SourceExportAttestation {
        schema: SOURCE_EXPORT_SCHEMA.to_string(),
        digest,
        digest_basis,
        events_digest,
    };
    verify_source_export_binding(&attestation, &stats, &ledger_events)?;
    Ok(attestation)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncIntegrity {
    pub schema: String,
    pub chain_head: String,
    pub events_digest: String,
    pub event_count: i64,
    pub archive: Option<ArchiveIntegrity>,
    pub source_export: SourceExportAttestation,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncRequest {
    pub idempotency_key: String,
    pub session: SyncSession,
    pub events_count: i64,
    pub summary: SyncSummary,
    pub events: Vec<EventRecord>,
    pub events_digest: String,
    pub integrity: SyncIntegrity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResponse {
    pub receipt: CloudReceipt,
    pub source_export: SourceExportAttestation,
    #[serde(default)]
    pub archive_upload_url: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub audit_id: Option<String>,
    #[serde(default)]
    pub signature_valid: Option<bool>,
    #[serde(default)]
    pub chain_valid: Option<bool>,
    #[serde(default)]
    pub events_digest: Option<String>,
    #[serde(default)]
    pub chain_head: Option<String>,
    #[serde(default)]
    pub event_count: Option<i64>,
    #[serde(default)]
    pub vault_retention: Option<Value>,
}

/// Deterministic event digest, shared with `bbox export --include-events`.
pub fn events_digest(events: &[EventRecord]) -> String {
    let mut canonical = String::new();
    for event in events {
        canonical.push_str(&format!(
            "{}|{}|{}|{}|{}|{}\n",
            event.seq,
            event.ts_ms,
            event.kind,
            event.prev_hash,
            event.event_hash,
            event.payload_json
        ));
    }
    sha256_hex(canonical.as_bytes())
}

pub fn sync_idempotency_key(
    session_id: &str,
    events_digest: &str,
    archive_plaintext_sha256: Option<&str>,
) -> String {
    sha256_hex(
        format!(
            "sync\n{session_id}\n{events_digest}\n{}",
            archive_plaintext_sha256.unwrap_or("no-archive")
        )
        .as_bytes(),
    )
}

fn archive_plain_digest(archive: Option<&ArchiveIntegrity>) -> Option<&str> {
    archive.map(|a| a.plaintext_sha256.as_str())
}

/// Build a strict v2 request bound to an explicit `blackbox.session.v1` export.
/// The export's digest_basis/digest and events_digest are preserved verbatim so
/// the Action and cloud attest to exactly the same source export.
pub fn build_sync_request(
    ledger: &Ledger,
    session_id: &str,
    archive: Option<&ArchiveEnvelope>,
    source_export: &SourceExportAttestation,
) -> CloudResult<SyncRequest> {
    let stats = ledger.session_stats(session_id)?;
    let events = ledger.list_events(session_id, None)?;
    let events_digest = events_digest(&events);
    if events.len() as i64 != stats.events_count {
        return Err(CloudError::Verification(
            "event count changed while building sync body".to_string(),
        ));
    }
    if !stats.chain.valid {
        return Err(CloudError::Verification(
            "refusing to sync a session with an invalid local hash chain".to_string(),
        ));
    }
    verify_source_export_binding(source_export, &stats, &events)?;
    let archive_integrity = archive.map(ArchiveEnvelope::integrity);
    if let Some(archive) = archive {
        if archive.session_id != stats.session.id {
            return Err(CloudError::Verification(
                "archive session_id does not match sync session".to_string(),
            ));
        }
        archive.verify(None)?;
    }
    let integrity = SyncIntegrity {
        schema: SYNC_SCHEMA.to_string(),
        chain_head: stats.chain.head_hash.clone(),
        events_digest: events_digest.clone(),
        event_count: stats.events_count,
        archive: archive_integrity.clone(),
        source_export: source_export.clone(),
    };
    let session = SyncSession {
        id: stats.session.id.clone(),
        harness: stats.session.harness.clone(),
        cwd: stats.session.cwd.clone(),
        started_at: stats.session.started_at,
        ended_at: stats.session.ended_at,
        status: stats.session.status.clone(),
        total_tokens_in: stats.session.total_tokens_in,
        total_tokens_out: stats.session.total_tokens_out,
        total_cost_usd: stats.session.total_cost_usd,
        policy_hash: stats.session.policy_hash.clone(),
        redacted_count: stats.redacted_count,
        chain_valid: stats.chain.valid,
        chain_head: stats.chain.head_hash.clone(),
    };
    let summary = SyncSummary {
        events_count: stats.events_count,
        llm_calls: stats.llm_calls,
        tool_calls: stats.tool_calls,
        redacted_count: stats.redacted_count,
        chain_valid: stats.chain.valid,
        chain_head: stats.chain.head_hash,
        policy_hash: stats.session.policy_hash.clone(),
    };
    let idempotency_key = sync_idempotency_key(
        &session.id,
        &events_digest,
        archive_plain_digest(archive_integrity.as_ref()),
    );
    Ok(SyncRequest {
        idempotency_key,
        session,
        events_count: stats.events_count,
        summary,
        events,
        events_digest,
        integrity,
    })
}

/// Alias retained for callers that want to make the source-export binding
/// explicit at the call site.
pub fn build_sync_request_with_source_export(
    ledger: &Ledger,
    session_id: &str,
    archive: Option<&ArchiveEnvelope>,
    source_export: &SourceExportAttestation,
) -> CloudResult<SyncRequest> {
    build_sync_request(ledger, session_id, archive, source_export)
}

impl SyncRequest {
    /// Fail closed if the body was modified after its idempotency key was
    /// derived, or if its internal integrity block disagrees.
    pub fn verify_self_consistency(&self) -> CloudResult<()> {
        if !is_hex_64(&self.idempotency_key) {
            return Err(CloudError::Verification(
                "sync idempotency_key must be 64 lowercase hex characters".to_string(),
            ));
        }
        if self.session.id.is_empty() || !self.session.chain_valid || !self.summary.chain_valid {
            return Err(CloudError::Verification(
                "refusing to sync a session with an invalid local hash chain".to_string(),
            ));
        }
        if self
            .events
            .iter()
            .any(|event| event.session_id != self.session.id)
        {
            return Err(CloudError::Verification(
                "sync events contain a different session_id".to_string(),
            ));
        }
        let mut expected_prev = bbox_core::GENESIS_HASH.to_string();
        let mut previous_seq = 0i64;
        for event in &self.events {
            if event.seq <= previous_seq {
                return Err(CloudError::Verification(format!(
                    "event #{} is not strictly increasing",
                    event.seq
                )));
            }
            if event.prev_hash != expected_prev {
                return Err(CloudError::Verification(format!(
                    "event #{} prev_hash does not link to the previous event",
                    event.seq
                )));
            }
            let recomputed = bbox_core::chain_event_hash(
                &event.prev_hash,
                event.seq,
                event.ts_ms,
                &event.kind,
                &event.payload_json,
            );
            if recomputed != event.event_hash {
                return Err(CloudError::Verification(format!(
                    "event #{} hash mismatch",
                    event.seq
                )));
            }
            expected_prev = event.event_hash.clone();
            previous_seq = event.seq;
        }
        if let Some(last) = self.events.last() {
            if last.event_hash != self.session.chain_head {
                return Err(CloudError::Verification(
                    "sync chain_head does not match the event chain".to_string(),
                ));
            }
        } else if self.session.chain_head != bbox_core::GENESIS_HASH {
            return Err(CloudError::Verification(
                "empty sync must use the genesis chain head".to_string(),
            ));
        }
        let llm_calls = self
            .events
            .iter()
            .filter(|event| event.kind == "llm_call")
            .count() as i64;
        let tool_calls = self
            .events
            .iter()
            .filter(|event| event.kind == "tool_call")
            .count() as i64;
        let redacted_count: i64 = self.events.iter().map(|event| event.redacted_count).sum();
        if self.summary.events_count != self.events_count
            || self.summary.llm_calls != llm_calls
            || self.summary.tool_calls != tool_calls
            || self.summary.redacted_count != redacted_count
            || self.summary.redacted_count != self.session.redacted_count
            || !self.summary.chain_valid
            || self.summary.chain_head != self.session.chain_head
        {
            return Err(CloudError::Verification(
                "sync summary does not match the events/session".to_string(),
            ));
        }
        let digest = events_digest(&self.events);
        if digest != self.events_digest {
            return Err(CloudError::Verification(
                "sync events_digest does not match events array".to_string(),
            ));
        }
        if self.events.len() as i64 != self.events_count {
            return Err(CloudError::Verification(
                "sync events_count does not match events array".to_string(),
            ));
        }
        if self.integrity.schema != SYNC_SCHEMA
            || self.integrity.chain_head != self.session.chain_head
            || self.integrity.events_digest != self.events_digest
            || self.integrity.event_count != self.events_count
        {
            return Err(CloudError::Verification(
                "sync integrity block does not match request".to_string(),
            ));
        }
        let source = &self.integrity.source_export;
        if source.schema != SOURCE_EXPORT_SCHEMA
            || !is_hex_64(&source.digest)
            || !is_hex_64(&source.events_digest)
            || source.events_digest != self.events_digest
        {
            return Err(CloudError::Verification(
                "sync source_export does not match the events".to_string(),
            ));
        }
        let source_digest = sha256_hex(source.digest_basis.as_bytes());
        if !constant_time_str_eq(&source_digest, &source.digest) {
            return Err(CloudError::Verification(
                "sync source_export digest does not match digest_basis".to_string(),
            ));
        }
        let source_body = parse_source_export_digest_body(&source.digest_basis)?;
        let expected_session = Session {
            id: self.session.id.clone(),
            harness: self.session.harness.clone(),
            cwd: self.session.cwd.clone(),
            started_at: self.session.started_at,
            ended_at: self.session.ended_at,
            status: self.session.status.clone(),
            total_tokens_in: self.session.total_tokens_in,
            total_tokens_out: self.session.total_tokens_out,
            total_cost_usd: self.session.total_cost_usd,
            policy_hash: self.session.policy_hash.clone(),
        };
        let expected_chain = ChainStatus {
            session_id: self.session.id.clone(),
            valid: true,
            events: self.events_count,
            head_hash: self.session.chain_head.clone(),
            error: None,
        };
        if source_body.generated_at_ms < 0
            || source_body.session != expected_session
            || source_body.events_count != self.events_count
            || source_body.llm_calls != self.summary.llm_calls
            || source_body.tool_calls != self.summary.tool_calls
            || source_body.redacted_count != self.summary.redacted_count
            || source_body.chain != expected_chain
        {
            return Err(CloudError::Verification(
                "sync source_export does not match the session/summary/chain".to_string(),
            ));
        }
        let expected = sync_idempotency_key(
            &self.session.id,
            &self.events_digest,
            archive_plain_digest(self.integrity.archive.as_ref()),
        );
        if expected != self.idempotency_key {
            return Err(CloudError::Verification(
                "sync idempotency key does not match body".to_string(),
            ));
        }
        if let Some(archive) = &self.integrity.archive {
            if archive.schema != ARCHIVE_SCHEMA || archive.algorithm != ARCHIVE_ALGORITHM {
                return Err(CloudError::Verification(
                    "sync archive descriptor has wrong schema or algorithm".to_string(),
                ));
            }
            if !is_hex_64(&archive.key_id)
                || !is_hex_64(&archive.ciphertext_sha256)
                || !is_hex_64(&archive.plaintext_sha256)
            {
                return Err(CloudError::Verification(
                    "sync archive key/hash fields must be 64 lowercase hex characters".to_string(),
                ));
            }
            let nonce = decode_base64(&archive.nonce)?;
            if nonce.len() != 12 {
                return Err(CloudError::Verification(
                    "sync archive nonce must be 12 bytes".to_string(),
                ));
            }
            if archive.ciphertext_bytes < 16
                || archive.plaintext_bytes.checked_add(16) != Some(archive.ciphertext_bytes)
            {
                return Err(CloudError::Verification(
                    "sync archive byte lengths are inconsistent with AES-256-GCM".to_string(),
                ));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Receipts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudReceipt {
    pub receipt_id: String,
    pub kind: String,
    pub org_id: String,
    pub session_id: String,
    pub idempotency_key: String,
    pub key_id: String,
    pub created_at_ms: i64,
    #[serde(default)]
    pub events_digest: Option<String>,
    #[serde(default)]
    pub chain_head: Option<String>,
    pub event_count: i64,
    #[serde(default)]
    pub ciphertext_sha256: Option<String>,
    #[serde(default)]
    pub plaintext_sha256: Option<String>,
    #[serde(default)]
    pub source_export_digest: Option<String>,
    #[serde(default)]
    pub source_export_digest_basis_sha256: Option<String>,
    pub payload: String,
    pub signature: String,
    pub public_key: String,
    pub algorithm: String,
}

#[derive(Debug, Clone)]
pub struct ReceiptExpectation<'a> {
    pub kind: &'a str,
    pub org_id: Option<&'a str>,
    pub session_id: &'a str,
    pub idempotency_key: &'a str,
    pub events_digest: Option<&'a str>,
    pub chain_head: Option<&'a str>,
    pub event_count: Option<i64>,
    pub ciphertext_sha256: Option<&'a str>,
    pub plaintext_sha256: Option<&'a str>,
    pub source_export_digest: Option<&'a str>,
    pub source_export_digest_basis_sha256: Option<&'a str>,
}

/// The exact receipt payload. The cloud must sign this same byte sequence.
#[allow(clippy::too_many_arguments)]
pub fn receipt_payload(
    receipt_id: &str,
    kind: &str,
    org_id: &str,
    session_id: &str,
    idempotency_key: &str,
    key_id: &str,
    created_at_ms: i64,
    events_digest: Option<&str>,
    chain_head: Option<&str>,
    event_count: i64,
    ciphertext_sha256: Option<&str>,
    plaintext_sha256: Option<&str>,
    source_export_digest: Option<&str>,
    source_export_digest_basis_sha256: Option<&str>,
) -> String {
    let mut lines = vec![
        RECEIPT_SCHEMA,
        receipt_id,
        kind,
        org_id,
        session_id,
        idempotency_key,
        key_id,
        &created_at_ms.to_string(),
        events_digest.unwrap_or(""),
        chain_head.unwrap_or(""),
        &event_count.to_string(),
        ciphertext_sha256.unwrap_or(""),
        plaintext_sha256.unwrap_or(""),
    ];
    // Preserve the original v1 archive payload shape. Strict sync receipts
    // append both source-export bindings after the existing fields.
    if source_export_digest.is_some() || source_export_digest_basis_sha256.is_some() {
        lines.push(source_export_digest.unwrap_or(""));
        lines.push(source_export_digest_basis_sha256.unwrap_or(""));
    }
    lines.join("\n")
}

impl CloudReceipt {
    pub fn expected_payload(&self) -> String {
        receipt_payload(
            &self.receipt_id,
            &self.kind,
            &self.org_id,
            &self.session_id,
            &self.idempotency_key,
            &self.key_id,
            self.created_at_ms,
            self.events_digest.as_deref(),
            self.chain_head.as_deref(),
            self.event_count,
            self.ciphertext_sha256.as_deref(),
            self.plaintext_sha256.as_deref(),
            self.source_export_digest.as_deref(),
            self.source_export_digest_basis_sha256.as_deref(),
        )
    }

    /// Verify the pinned key, key_id, exact payload and Ed25519 signature.
    pub fn verify_signature(&self, pinned: &PinnedPublicKey) -> CloudResult<()> {
        if self.algorithm != "ed25519" {
            return Err(CloudError::Verification(format!(
                "unsupported receipt signature algorithm `{}`",
                self.algorithm
            )));
        }
        verify_key_binding(pinned, &self.public_key, &self.key_id)?;
        let expected = self.expected_payload();
        if !constant_time_str_eq(&expected, &self.payload) {
            return Err(CloudError::Verification(
                "receipt payload does not match its signed fields".to_string(),
            ));
        }
        pinned.verify(self.payload.as_bytes(), &self.signature)
    }

    /// Verify signature and all caller-known fields. Optional fields compare
    /// with null/empty equivalence because the canonical payload uses `''`.
    pub fn verify(
        &self,
        pinned: &PinnedPublicKey,
        expected: &ReceiptExpectation<'_>,
    ) -> CloudResult<()> {
        self.verify_signature(pinned)?;
        if self.kind != expected.kind {
            return Err(CloudError::Verification(format!(
                "receipt kind `{}` does not match expected `{}`",
                self.kind, expected.kind
            )));
        }
        if let Some(org_id) = expected.org_id {
            if self.org_id != org_id {
                return Err(CloudError::Verification(
                    "receipt org_id does not match the configured tenant".to_string(),
                ));
            }
        }
        if self.session_id != expected.session_id {
            return Err(CloudError::Verification(
                "receipt session_id does not match the requested session".to_string(),
            ));
        }
        if self.idempotency_key != expected.idempotency_key {
            return Err(CloudError::Verification(
                "receipt idempotency_key does not match the request".to_string(),
            ));
        }
        if !opt_eq(self.events_digest.as_deref(), expected.events_digest) {
            return Err(CloudError::Verification(
                "receipt events_digest does not match the request".to_string(),
            ));
        }
        if !opt_eq(self.chain_head.as_deref(), expected.chain_head) {
            return Err(CloudError::Verification(
                "receipt chain_head does not match the local chain".to_string(),
            ));
        }
        if let Some(event_count) = expected.event_count {
            if event_count >= 0 && self.event_count != event_count {
                return Err(CloudError::Verification(
                    "receipt event_count does not match the request".to_string(),
                ));
            }
        }
        if !opt_eq(
            self.ciphertext_sha256.as_deref(),
            expected.ciphertext_sha256,
        ) {
            return Err(CloudError::Verification(
                "receipt ciphertext_sha256 does not match the archive envelope".to_string(),
            ));
        }
        if !opt_eq(self.plaintext_sha256.as_deref(), expected.plaintext_sha256) {
            return Err(CloudError::Verification(
                "receipt plaintext_sha256 does not match the archive plaintext".to_string(),
            ));
        }
        if !opt_eq(
            self.source_export_digest.as_deref(),
            expected.source_export_digest,
        ) {
            return Err(CloudError::Verification(
                "receipt source_export_digest does not match the source export".to_string(),
            ));
        }
        if !opt_eq(
            self.source_export_digest_basis_sha256.as_deref(),
            expected.source_export_digest_basis_sha256,
        ) {
            return Err(CloudError::Verification(
                "receipt source_export digest_basis binding does not match".to_string(),
            ));
        }
        Ok(())
    }
}

fn opt_eq(actual: Option<&str>, expected: Option<&str>) -> bool {
    let normalize = |v: Option<&str>| v.filter(|s| !s.is_empty());
    normalize(actual) == normalize(expected)
}

fn verify_key_binding(
    pinned: &PinnedPublicKey,
    public_key_base64: &str,
    key_id: &str,
) -> CloudResult<()> {
    let raw = decode_base64(public_key_base64)
        .map_err(|_| CloudError::Verification("public_key is not valid base64".to_string()))?;
    let actual_key_id = sha256_hex(&raw);
    if !constant_time_str_eq(&actual_key_id, key_id) {
        return Err(CloudError::Verification(
            "receipt/policy key_id does not match the public key".to_string(),
        ));
    }
    if !constant_time_str_eq(&actual_key_id, &pinned.key_id)
        || raw != decode_base64(&pinned.public_key_base64).unwrap_or_default()
    {
        return Err(CloudError::Verification(
            "receipt/policy was signed by a key other than the pinned key".to_string(),
        ));
    }
    Ok(())
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn is_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn decode_base64(value: &str) -> CloudResult<Vec<u8>> {
    BASE64
        .decode(value.as_bytes())
        .map_err(|e| CloudError::Verification(format!("invalid base64: {e}")))
}

pub fn encode_base64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

// ---------------------------------------------------------------------------
// Archive upload and reconciliation wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveUploadInfo {
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub ciphertext_sha256: Option<String>,
    #[serde(default)]
    pub ciphertext_bytes: Option<u64>,
    #[serde(default)]
    pub plaintext_sha256: Option<String>,
    #[serde(default)]
    pub plaintext_bytes: Option<u64>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub retention: Option<Value>,
    #[serde(default)]
    pub retention_until: Option<String>,
    #[serde(default)]
    pub retention_years: Option<u64>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveUploadResponse {
    pub receipt: CloudReceipt,
    #[serde(default)]
    pub archive: Option<ArchiveUploadInfo>,
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub ciphertext_sha256: Option<String>,
    #[serde(default)]
    pub ciphertext_bytes: Option<u64>,
    #[serde(default)]
    pub plaintext_sha256: Option<String>,
    #[serde(default)]
    pub plaintext_bytes: Option<u64>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub retention: Option<Value>,
    #[serde(default)]
    pub retention_until: Option<String>,
    #[serde(default)]
    pub retention_years: Option<u64>,
}

impl ArchiveUploadResponse {
    pub fn key_id(&self) -> Option<&str> {
        self.archive
            .as_ref()
            .and_then(|a| a.key_id.as_deref())
            .or(self.key_id.as_deref())
    }

    pub fn ciphertext_sha256(&self) -> Option<&str> {
        self.archive
            .as_ref()
            .and_then(|a| a.ciphertext_sha256.as_deref())
            .or(self.ciphertext_sha256.as_deref())
    }

    pub fn plaintext_sha256(&self) -> Option<&str> {
        self.archive
            .as_ref()
            .and_then(|a| a.plaintext_sha256.as_deref())
            .or(self.plaintext_sha256.as_deref())
    }

    pub fn ciphertext_bytes(&self) -> Option<u64> {
        self.archive
            .as_ref()
            .and_then(|a| a.ciphertext_bytes)
            .or(self.size)
            .or(self.ciphertext_bytes)
    }

    pub fn plaintext_bytes(&self) -> Option<u64> {
        self.archive
            .as_ref()
            .and_then(|a| a.plaintext_bytes)
            .or(self.plaintext_bytes)
    }

    pub fn retention(&self) -> Option<Value> {
        if let Some(value) = self
            .archive
            .as_ref()
            .and_then(|a| a.retention.as_ref())
            .or(self.retention.as_ref())
        {
            return Some(value.clone());
        }
        let years = self
            .archive
            .as_ref()
            .and_then(|a| a.retention_years)
            .or(self.retention_years)?;
        let until = self
            .archive
            .as_ref()
            .and_then(|a| a.retention_until.as_deref())
            .or(self.retention_until.as_deref());
        Some(serde_json::json!({
            "years": years,
            "mode": "WORM",
            "retention_until": until,
        }))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconcileArchive {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub receipt_id: Option<String>,
    #[serde(default)]
    pub upload_url: Option<String>,
    #[serde(default)]
    pub archive_upload_url: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub ciphertext_sha256: Option<String>,
    #[serde(default)]
    pub ciphertext_bytes: Option<u64>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub plaintext_sha256: Option<String>,
    #[serde(default)]
    pub plaintext_bytes: Option<u64>,
    #[serde(default)]
    pub retention: Option<Value>,
    #[serde(default)]
    pub retention_until: Option<String>,
    #[serde(default)]
    pub retention_years: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileResponse {
    /// Compatibility alias for the primary sync receipt.
    #[serde(default)]
    pub receipt: Option<CloudReceipt>,
    /// Primary sync receipt. The cloud keeps this available after archive
    /// completion and returns the archive receipt separately.
    #[serde(default)]
    pub sync_receipt: Option<CloudReceipt>,
    #[serde(default)]
    pub archive_receipt: Option<CloudReceipt>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub audit_status: Option<String>,
    #[serde(default)]
    pub archive_status: Option<String>,
    #[serde(default)]
    pub chain_valid: Option<bool>,
    #[serde(default)]
    pub event_count: Option<i64>,
    #[serde(default)]
    pub events_digest: Option<String>,
    #[serde(default)]
    pub chain_head: Option<String>,
    #[serde(default)]
    pub sync_receipt_id: Option<String>,
    #[serde(default)]
    pub archive: Option<ReconcileArchive>,
    #[serde(default)]
    pub archive_upload_url: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

impl ReconcileResponse {
    pub fn upload_url(&self) -> Option<&str> {
        self.archive_upload_url
            .as_deref()
            .or_else(|| self.archive.as_ref()?.upload_url.as_deref())
            .or_else(|| self.archive.as_ref()?.archive_upload_url.as_deref())
    }

    pub fn expires_at(&self) -> Option<i64> {
        self.expires_at
            .or_else(|| self.archive.as_ref()?.expires_at)
    }
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum SigningMode {
    /// `${timestamp}.${rawBody}` (sync, and policy if signed)
    Body,
    /// `${timestamp}.${idempotency_key}.${rawBody}` (archive)
    Archive,
    /// `${timestamp}.` (GET)
    Empty,
}

pub struct CloudV2Client {
    cfg: CloudV2Config,
    http: reqwest::Client,
}

impl CloudV2Client {
    pub fn new(cfg: CloudV2Config) -> CloudResult<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(cfg.connect_timeout)
            .timeout(cfg.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("bbox-cloud-v2/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| CloudError::Http(format!("cannot build HTTP client: {e}")))?;
        Ok(Self { cfg, http })
    }

    pub fn config(&self) -> &CloudV2Config {
        &self.cfg
    }

    pub fn pinned_public_key(&self) -> &PinnedPublicKey {
        &self.cfg.pinned_public_key
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.cfg.base_url, path)
    }

    fn hmac(
        &self,
        timestamp: &str,
        mode: SigningMode,
        idempotency_key: Option<&str>,
        body: &[u8],
    ) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.cfg.token.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        if let SigningMode::Archive = mode {
            mac.update(idempotency_key.unwrap_or("").as_bytes());
            mac.update(b".");
        }
        if !matches!(mode, SigningMode::Empty) {
            mac.update(body);
        }
        hex::encode(mac.finalize().into_bytes())
    }

    async fn send(
        &self,
        method: reqwest::Method,
        url: String,
        body: Vec<u8>,
        idempotency_key: Option<&str>,
        signing: SigningMode,
        extra_headers: &[(&str, &str)],
    ) -> CloudResult<Vec<u8>> {
        let attempts = self.cfg.max_retries.saturating_add(1);
        let mut last_error = CloudError::Http("request was not attempted".to_string());
        for attempt in 0..attempts {
            if attempt > 0 {
                let shift = (attempt - 1).min(16);
                let delay = self
                    .cfg
                    .retry_base_delay
                    .saturating_mul(1u32 << shift)
                    .min(self.cfg.retry_max_delay);
                tokio::time::sleep(delay).await;
            }
            let timestamp = (bbox_core::now_ms() / 1000).to_string();
            let signature = self.hmac(&timestamp, signing, idempotency_key, &body);
            if !is_hex_64(&signature) {
                return Err(CloudError::Crypto("HMAC output was not hex".to_string()));
            }
            let mut request = self
                .http
                .request(method.clone(), &url)
                .bearer_auth(&self.cfg.token)
                .header("x-blackbox-timestamp", &timestamp)
                .header("x-blackbox-signature", format!("sha256={signature}"));
            if let Some(key) = idempotency_key {
                request = request.header("x-blackbox-idempotency-key", key);
            }
            for (name, value) in extra_headers {
                request = request.header(*name, *value);
            }
            if !body.is_empty() {
                request = request
                    .header("content-type", "application/json")
                    .body(body.clone());
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(err) => {
                    let retryable = err.is_timeout() || err.is_connect() || err.is_request();
                    last_error = CloudError::Http(format!("{} {} failed: {err}", method, url));
                    if retryable && attempt + 1 < attempts {
                        continue;
                    }
                    return Err(last_error);
                }
            };
            let status = response.status();
            let response_body = response
                .bytes()
                .await
                .map_err(|e| CloudError::Http(format!("cannot read cloud response body: {e}")))?;
            if status.is_success() {
                return Ok(response_body.to_vec());
            }
            let retryable = status == reqwest::StatusCode::REQUEST_TIMEOUT
                || status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || status.is_server_error();
            let text = String::from_utf8_lossy(&response_body);
            let mut preview: String = text.chars().take(512).collect();
            if text.chars().count() > 512 {
                preview.push('…');
            }
            last_error = CloudError::Http(format!(
                "{} {} returned {}: {}",
                method, url, status, preview
            ));
            if retryable && attempt + 1 < attempts {
                continue;
            }
            return Err(last_error);
        }
        Err(last_error)
    }

    pub async fn fetch_policy(&self) -> CloudResult<VerifiedPolicy> {
        let expected_org = self.cfg.require_org_id()?;
        let body = self
            .send(
                reqwest::Method::GET,
                self.url("/v1/policies/latest"),
                Vec::new(),
                None,
                SigningMode::Empty,
                &[],
            )
            .await?;
        let verified = parse_policy_response(&body, &self.cfg.pinned_public_key)?;
        if verified.envelope.org_id != expected_org {
            return Err(CloudError::Verification(
                "policy org_id does not match BBOX_CLOUD_ORG_ID".to_string(),
            ));
        }
        Ok(verified)
    }

    pub async fn sync(&self, request: &SyncRequest) -> CloudResult<(SyncResponse, Vec<u8>)> {
        self.cfg.require_org_id()?;
        request.verify_self_consistency()?;
        let body = serde_json::to_vec(request)?;
        let response_bytes = self
            .send(
                reqwest::Method::POST,
                self.url("/v1/sync/session"),
                body,
                Some(&request.idempotency_key),
                SigningMode::Body,
                &[],
            )
            .await?;
        let response: SyncResponse = serde_json::from_slice(&response_bytes).map_err(|e| {
            CloudError::InvalidResponse(format!("sync response is not valid v2 JSON: {e}"))
        })?;
        self.verify_sync_response(request, &response)?;
        Ok((response, response_bytes))
    }

    pub fn verify_sync_response(
        &self,
        request: &SyncRequest,
        response: &SyncResponse,
    ) -> CloudResult<()> {
        let archive = request.integrity.archive.as_ref();
        let source = &request.integrity.source_export;
        let source_basis_hash = sha256_hex(source.digest_basis.as_bytes());
        let expected = ReceiptExpectation {
            kind: "sync",
            org_id: Some(self.cfg.require_org_id()?),
            session_id: &request.session.id,
            idempotency_key: &request.idempotency_key,
            events_digest: Some(&request.events_digest),
            chain_head: Some(&request.session.chain_head),
            event_count: Some(request.events_count),
            ciphertext_sha256: archive.map(|a| a.ciphertext_sha256.as_str()),
            plaintext_sha256: archive.map(|a| a.plaintext_sha256.as_str()),
            source_export_digest: Some(&source.digest),
            source_export_digest_basis_sha256: Some(&source_basis_hash),
        };
        response
            .receipt
            .verify(&self.cfg.pinned_public_key, &expected)?;
        if response.source_export != request.integrity.source_export {
            return Err(CloudError::Verification(
                "sync response source_export does not match the request".to_string(),
            ));
        }
        if let Some(value) = &response.session_id {
            if value != &request.session.id {
                return Err(CloudError::Verification(
                    "sync response session_id does not match request".to_string(),
                ));
            }
        }
        if let Some(value) = &response.events_digest {
            if value != &request.events_digest {
                return Err(CloudError::Verification(
                    "sync response events_digest does not match request".to_string(),
                ));
            }
        }
        if let Some(value) = &response.chain_head {
            if value != &request.session.chain_head {
                return Err(CloudError::Verification(
                    "sync response chain_head does not match request".to_string(),
                ));
            }
        }
        if let Some(value) = response.event_count {
            if value != request.events_count {
                return Err(CloudError::Verification(
                    "sync response event_count does not match request".to_string(),
                ));
            }
        }
        if response.signature_valid == Some(false) || response.chain_valid == Some(false) {
            return Err(CloudError::Verification(
                "sync response reports invalid signature or chain".to_string(),
            ));
        }
        Ok(())
    }

    /// Resolve and validate an upload URL. Tokens are only ever sent to the
    /// configured cloud origin, never to an arbitrary host returned by a
    /// response or reconciliation payload.
    pub fn validate_upload_url(
        &self,
        raw: &str,
        expires_at: Option<i64>,
        session_id: &str,
    ) -> CloudResult<String> {
        if raw.trim().is_empty() {
            return Err(CloudError::InvalidResponse(
                "cloud returned an empty archive upload URL".to_string(),
            ));
        }
        if let Some(expires_at) = expires_at {
            if bbox_core::now_ms() >= expires_at {
                return Err(CloudError::Verification(
                    "archive upload URL has expired; run `bbox cloud reconcile`".to_string(),
                ));
            }
        }
        let base = reqwest::Url::parse(&format!("{}/", self.cfg.base_url))
            .map_err(|_| CloudError::Config("invalid cloud base URL".to_string()))?;
        let target = match reqwest::Url::parse(raw) {
            Ok(url) => url,
            Err(_) => base.join(raw).map_err(|e| {
                CloudError::InvalidResponse(format!("invalid archive upload URL: {e}"))
            })?,
        };
        ensure_secure_or_loopback(&target)?;
        let same_origin = target.scheme() == base.scheme()
            && target.host_str() == base.host_str()
            && target.port_or_known_default() == base.port_or_known_default();
        if !same_origin {
            return Err(CloudError::Verification(format!(
                "archive upload URL origin `{}` does not match cloud origin `{}`",
                target.origin().ascii_serialization(),
                base.origin().ascii_serialization()
            )));
        }
        let expected_path = format!("/v1/sync/archive/{}", urlencoding(session_id));
        if target.path() != expected_path {
            return Err(CloudError::Verification(format!(
                "archive upload URL path `{}` does not match session `{session_id}`",
                target.path()
            )));
        }
        Ok(target.to_string())
    }

    pub async fn upload_archive(
        &self,
        upload_url: &str,
        expires_at: Option<i64>,
        envelope: &ArchiveEnvelope,
        raw_envelope: &[u8],
        key: &super::archive::ArchiveKey,
    ) -> CloudResult<(ArchiveUploadResponse, Vec<u8>)> {
        self.cfg.require_org_id()?;
        envelope.verify(Some(key))?;
        let parsed: ArchiveEnvelope = serde_json::from_slice(raw_envelope).map_err(|e| {
            CloudError::Verification(format!("saved archive envelope is invalid: {e}"))
        })?;
        if &parsed != envelope {
            return Err(CloudError::Verification(
                "archive upload bytes do not match the verified in-memory envelope".to_string(),
            ));
        }
        let idempotency_key = super::archive::archive_idempotency_key(
            &envelope.session_id,
            &envelope.ciphertext_sha256,
        );
        if !is_hex_64(&idempotency_key) {
            return Err(CloudError::Verification(
                "archive idempotency key is not hex".to_string(),
            ));
        }
        let url = self.validate_upload_url(upload_url, expires_at, &envelope.session_id)?;
        let response_bytes = self
            .send(
                reqwest::Method::PUT,
                url,
                raw_envelope.to_vec(),
                Some(&idempotency_key),
                SigningMode::Archive,
                &[("x-blackbox-ciphertext-sha256", &envelope.ciphertext_sha256)],
            )
            .await?;
        let response: ArchiveUploadResponse =
            serde_json::from_slice(&response_bytes).map_err(|e| {
                CloudError::InvalidResponse(format!("archive response is not valid v2 JSON: {e}"))
            })?;
        self.verify_archive_response(envelope, &idempotency_key, &response)?;
        Ok((response, response_bytes))
    }

    pub fn verify_archive_response(
        &self,
        envelope: &ArchiveEnvelope,
        idempotency_key: &str,
        response: &ArchiveUploadResponse,
    ) -> CloudResult<()> {
        let expected = ReceiptExpectation {
            kind: "archive",
            org_id: Some(self.cfg.require_org_id()?),
            session_id: &envelope.session_id,
            idempotency_key,
            events_digest: None,
            chain_head: None,
            event_count: Some(0),
            ciphertext_sha256: Some(&envelope.ciphertext_sha256),
            plaintext_sha256: Some(&envelope.plaintext_sha256),
            source_export_digest: None,
            source_export_digest_basis_sha256: None,
        };
        response
            .receipt
            .verify(&self.cfg.pinned_public_key, &expected)?;
        if response.ok != Some(true) {
            return Err(CloudError::Verification(
                "archive response did not confirm success".to_string(),
            ));
        }
        let response_session = response.session_id.as_deref().ok_or_else(|| {
            CloudError::Verification("archive response is missing session_id".to_string())
        })?;
        if response_session != envelope.session_id {
            return Err(CloudError::Verification(
                "archive response session_id does not match envelope".to_string(),
            ));
        }
        let key_id = response.key_id().ok_or_else(|| {
            CloudError::Verification("archive response is missing key_id".to_string())
        })?;
        let ciphertext_sha256 = response.ciphertext_sha256().ok_or_else(|| {
            CloudError::Verification("archive response is missing ciphertext_sha256".to_string())
        })?;
        let plaintext_sha256 = response.plaintext_sha256().ok_or_else(|| {
            CloudError::Verification("archive response is missing plaintext_sha256".to_string())
        })?;
        let ciphertext_bytes = response.ciphertext_bytes().ok_or_else(|| {
            CloudError::Verification("archive response is missing ciphertext_bytes".to_string())
        })?;
        let plaintext_bytes = response.plaintext_bytes().ok_or_else(|| {
            CloudError::Verification("archive response is missing plaintext_bytes".to_string())
        })?;
        if key_id != envelope.key_id {
            return Err(CloudError::Verification(
                "archive response key_id does not match envelope".to_string(),
            ));
        }
        if ciphertext_sha256 != envelope.ciphertext_sha256 {
            return Err(CloudError::Verification(
                "archive response ciphertext_sha256 does not match envelope".to_string(),
            ));
        }
        if plaintext_sha256 != envelope.plaintext_sha256 {
            return Err(CloudError::Verification(
                "archive response plaintext_sha256 does not match envelope".to_string(),
            ));
        }
        if ciphertext_bytes != envelope.ciphertext_bytes {
            return Err(CloudError::Verification(
                "archive response ciphertext_bytes does not match envelope".to_string(),
            ));
        }
        if plaintext_bytes != envelope.plaintext_bytes {
            return Err(CloudError::Verification(
                "archive response plaintext_bytes does not match envelope".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn reconcile(&self, session_id: &str) -> CloudResult<(ReconcileResponse, Vec<u8>)> {
        self.cfg.require_org_id()?;
        if session_id.is_empty()
            || !session_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(CloudError::Config("invalid session id".to_string()));
        }
        let path = format!("/v1/sync/session/{session_id}");
        let response_bytes = self
            .send(
                reqwest::Method::GET,
                self.url(&path),
                Vec::new(),
                None,
                SigningMode::Empty,
                &[],
            )
            .await?;
        let response: ReconcileResponse = serde_json::from_slice(&response_bytes).map_err(|e| {
            CloudError::InvalidResponse(format!("reconcile response is not valid v2 JSON: {e}"))
        })?;
        Ok((response, response_bytes))
    }

    /// Verify a reconciliation response against the saved sync request and
    /// archive envelope. Missing receipts are allowed only when the server
    /// explicitly reports a state that has no receipt yet.
    pub fn verify_reconcile(
        &self,
        session_id: &str,
        response: &ReconcileResponse,
        sync_request: Option<&SyncRequest>,
        archive: Option<&ArchiveEnvelope>,
    ) -> CloudResult<()> {
        let org_id = self.cfg.require_org_id()?;
        if let Some(value) = response.session_id.as_deref() {
            if value != session_id {
                return Err(CloudError::Verification(
                    "reconcile session_id does not match the requested session".to_string(),
                ));
            }
        }
        if let Some(value) = response.org_id.as_deref() {
            if value != org_id {
                return Err(CloudError::Verification(
                    "reconcile org_id does not match the configured tenant".to_string(),
                ));
            }
        }
        if let Some(value) = response.chain_valid {
            if !value {
                return Err(CloudError::Verification(
                    "reconcile reports an invalid chain".to_string(),
                ));
            }
        }
        if let Some(request) = sync_request {
            request.verify_self_consistency()?;
            if let Some(value) = response.event_count {
                if value != request.events_count {
                    return Err(CloudError::Verification(
                        "reconcile event_count does not match the saved sync".to_string(),
                    ));
                }
            }
            if let Some(value) = response.events_digest.as_deref() {
                if value != request.events_digest {
                    return Err(CloudError::Verification(
                        "reconcile events_digest does not match the saved sync".to_string(),
                    ));
                }
            }
            if let Some(value) = response.chain_head.as_deref() {
                if value != request.session.chain_head {
                    return Err(CloudError::Verification(
                        "reconcile chain_head does not match the saved sync".to_string(),
                    ));
                }
            }
        }
        if let Some(archive) = archive {
            if archive.session_id != session_id {
                return Err(CloudError::Verification(
                    "saved archive belongs to a different session".to_string(),
                ));
            }
            archive.verify(None)?;
            if let Some(info) = &response.archive {
                if let Some(value) = &info.key_id {
                    if value != &archive.key_id {
                        return Err(CloudError::Verification(
                            "reconcile archive key_id mismatch".to_string(),
                        ));
                    }
                }
                if let Some(value) = &info.ciphertext_sha256 {
                    if value != &archive.ciphertext_sha256 {
                        return Err(CloudError::Verification(
                            "reconcile archive ciphertext_sha256 mismatch".to_string(),
                        ));
                    }
                }
                if let Some(value) = &info.plaintext_sha256 {
                    if value != &archive.plaintext_sha256 {
                        return Err(CloudError::Verification(
                            "reconcile archive plaintext_sha256 mismatch".to_string(),
                        ));
                    }
                }
                if let Some(value) = info.ciphertext_bytes.or(info.size) {
                    if value != archive.ciphertext_bytes {
                        return Err(CloudError::Verification(
                            "reconcile archive ciphertext_bytes mismatch".to_string(),
                        ));
                    }
                }
                if let Some(value) = info.plaintext_bytes {
                    if value != archive.plaintext_bytes {
                        return Err(CloudError::Verification(
                            "reconcile archive plaintext_bytes mismatch".to_string(),
                        ));
                    }
                }
            }
        }
        let Some(sync_receipt) = response.sync_receipt.as_ref().or(response.receipt.as_ref())
        else {
            let state = response
                .status
                .as_deref()
                .or(response.audit_status.as_deref())
                .or(response.archive_status.as_deref())
                .unwrap_or("");
            let missing = matches!(state, "missing" | "not_found")
                && response.upload_url().is_none()
                && response.archive.is_none()
                && response.session_id.is_none();
            if missing {
                return Err(CloudError::Verification(
                    "reconcile reports no synced session; run sync first".to_string(),
                ));
            }
            return Err(CloudError::Verification(
                "reconcile response has no signed sync receipt".to_string(),
            ));
        };
        if sync_receipt.kind != "sync" {
            return Err(CloudError::Verification(
                "reconcile sync_receipt has kind other than sync".to_string(),
            ));
        }
        sync_receipt.verify_signature(&self.cfg.pinned_public_key)?;
        let request = sync_request.ok_or_else(|| {
            CloudError::Verification(
                "reconcile returned a sync receipt but no local sync body exists".to_string(),
            )
        })?;
        request.verify_self_consistency()?;
        let sync_archive = request.integrity.archive.as_ref();
        let source = &request.integrity.source_export;
        let source_basis_hash = sha256_hex(source.digest_basis.as_bytes());
        let expected = ReceiptExpectation {
            kind: "sync",
            org_id: Some(self.cfg.require_org_id()?),
            session_id,
            idempotency_key: &request.idempotency_key,
            events_digest: Some(&request.events_digest),
            chain_head: Some(&request.session.chain_head),
            event_count: Some(request.events_count),
            ciphertext_sha256: sync_archive.map(|a| a.ciphertext_sha256.as_str()),
            plaintext_sha256: sync_archive.map(|a| a.plaintext_sha256.as_str()),
            source_export_digest: Some(&source.digest),
            source_export_digest_basis_sha256: Some(&source_basis_hash),
        };
        sync_receipt.verify(&self.cfg.pinned_public_key, &expected)?;
        let Some(archive) = archive else {
            if response.archive_receipt.is_some()
                || response.archive_status.as_deref() == Some("complete")
            {
                return Err(CloudError::Verification(
                    "reconcile reports a complete archive but no local envelope exists".to_string(),
                ));
            }
            return Ok(());
        };
        let archive_info = response.archive.as_ref().ok_or_else(|| {
            CloudError::Verification(
                "archive exists locally but reconcile has no archive state".to_string(),
            )
        })?;
        let archive_status = archive_info
            .status
            .as_deref()
            .or(response.archive_status.as_deref())
            .unwrap_or("");
        if archive_status != "complete" {
            if archive_status == "pending" {
                if response.archive_receipt.is_some() {
                    return Err(CloudError::Verification(
                        "reconcile pending archive includes an archive receipt".to_string(),
                    ));
                }
                return Ok(());
            }
            return Err(CloudError::Verification(format!(
                "reconcile archive state `{archive_status}` is not supported"
            )));
        }
        let archive_receipt = response.archive_receipt.as_ref().ok_or_else(|| {
            CloudError::Verification(
                "archive exists locally but reconcile has no archive receipt".to_string(),
            )
        })?;
        if archive_receipt.kind != "archive" {
            return Err(CloudError::Verification(
                "reconcile archive_receipt has kind other than archive".to_string(),
            ));
        }
        if archive_receipt.receipt_id == sync_receipt.receipt_id {
            return Err(CloudError::Verification(
                "reconcile sync and archive receipts share an id".to_string(),
            ));
        }
        let idempotency_key = super::archive::archive_idempotency_key(
            &archive.session_id,
            &archive.ciphertext_sha256,
        );
        let expected = ReceiptExpectation {
            kind: "archive",
            org_id: Some(self.cfg.require_org_id()?),
            session_id,
            idempotency_key: &idempotency_key,
            events_digest: None,
            chain_head: None,
            event_count: Some(0),
            ciphertext_sha256: Some(&archive.ciphertext_sha256),
            plaintext_sha256: Some(&archive.plaintext_sha256),
            source_export_digest: None,
            source_export_digest_basis_sha256: None,
        };
        archive_receipt.verify(&self.cfg.pinned_public_key, &expected)?;
        if archive_info.receipt_id.as_deref() != Some(archive_receipt.receipt_id.as_str()) {
            return Err(CloudError::Verification(
                "reconcile archive.receipt_id does not match archive receipt".to_string(),
            ));
        }
        Ok(())
    }
}

/// Convenience helper: build a sync request from the ledger and archive.
pub fn build_sync_request_from_ledger(
    ledger: &Ledger,
    session_id: &str,
    archive: Option<&ArchiveEnvelope>,
    source_export: &SourceExportAttestation,
) -> CloudResult<SyncRequest> {
    build_sync_request(ledger, session_id, archive, source_export)
}

/// Convenience helper: local archive path is `<BBOX_HOME>/cloud-outbox/<id>/archive.json`.
pub fn outbox_archive_path(home: &Path, session_id: &str) -> CloudResult<std::path::PathBuf> {
    super::archive::archive_path(home, session_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[11u8; 32])
    }

    fn pinned() -> PinnedPublicKey {
        let key = signing_key();
        PinnedPublicKey::from_base64(&BASE64.encode(key.verifying_key().to_bytes())).unwrap()
    }

    fn signed_receipt(key: &SigningKey, kind: &str) -> CloudReceipt {
        let key_id = sha256_hex(&key.verifying_key().to_bytes());
        let payload = receipt_payload(
            "rcpt_1",
            kind,
            "org_1",
            "s_1",
            "a".repeat(64).as_str(),
            &key_id,
            1_700_000_000_000,
            Some("b".repeat(64).as_str()),
            Some("c".repeat(64).as_str()),
            7,
            None,
            None,
            None,
            None,
        );
        let signature = BASE64.encode(key.sign(payload.as_bytes()).to_bytes());
        CloudReceipt {
            receipt_id: "rcpt_1".to_string(),
            kind: kind.to_string(),
            org_id: "org_1".to_string(),
            session_id: "s_1".to_string(),
            idempotency_key: "a".repeat(64),
            key_id,
            created_at_ms: 1_700_000_000_000,
            events_digest: Some("b".repeat(64)),
            chain_head: Some("c".repeat(64)),
            event_count: 7,
            ciphertext_sha256: None,
            plaintext_sha256: None,
            source_export_digest: None,
            source_export_digest_basis_sha256: None,
            payload,
            signature,
            public_key: BASE64.encode(key.verifying_key().to_bytes()),
            algorithm: "ed25519".to_string(),
        }
    }

    #[test]
    fn receipt_payload_matches_contract_exactly() {
        let payload = receipt_payload(
            "r",
            "sync",
            "o",
            "s",
            "i",
            "k",
            123,
            Some("d"),
            Some("h"),
            9,
            Some("c"),
            Some("p"),
            None,
            None,
        );
        assert_eq!(
            payload,
            "blackbox.cloud.receipt.v1\nr\nsync\no\ns\ni\nk\n123\nd\nh\n9\nc\np"
        );
        assert!(!payload.ends_with('\n'));
    }

    #[test]
    fn receipt_accepts_valid_signature_and_rejects_tampering() {
        let key = signing_key();
        let receipt = signed_receipt(&key, "sync");
        let expected = ReceiptExpectation {
            kind: "sync",
            org_id: Some("org_1"),
            session_id: "s_1",
            idempotency_key: &"a".repeat(64),
            events_digest: Some(&"b".repeat(64)),
            chain_head: Some(&"c".repeat(64)),
            event_count: Some(7),
            ciphertext_sha256: None,
            plaintext_sha256: None,
            source_export_digest: None,
            source_export_digest_basis_sha256: None,
        };
        receipt.verify(&pinned(), &expected).unwrap();

        let mut tampered = receipt.clone();
        tampered.payload.push('x');
        assert!(tampered.verify(&pinned(), &expected).is_err());

        let mut wrong_org = receipt.clone();
        wrong_org.org_id = "org_2".to_string();
        assert!(wrong_org.verify(&pinned(), &expected).is_err());
    }

    #[test]
    fn untenanted_config_is_rejected_for_strict_sync() {
        let cfg = CloudV2Config::new(
            "https://cloud.example",
            "token",
            pinned(),
            None,
            Duration::from_secs(1),
            0,
        )
        .unwrap();
        let client = CloudV2Client::new(cfg).unwrap();
        assert!(client.cfg.require_org_id().is_err());
    }
}
