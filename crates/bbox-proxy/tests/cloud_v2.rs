// SPDX-License-Identifier: Apache-2.0
//! Integration tests for the strict cloud v2 client against an in-process mock
//! control plane. These tests never use the network.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bbox_core::{now_ms, sha256_hex, Ledger, NewEvent};
use bbox_proxy::cloud::archive::{
    archive_idempotency_key, build_archive_plaintext, encrypt_archive_with_nonce,
};
use bbox_proxy::cloud::v2::{
    build_sync_request, events_digest, policy_signing_payload, receipt_payload,
    sync_idempotency_key, SourceExportAttestation, POLICY_SCHEMA, SOURCE_EXPORT_SCHEMA,
    SYNC_SCHEMA,
};
use bbox_proxy::cloud::{
    ArchiveEnvelope, ArchiveKey, CloudReceipt, CloudV2Client, CloudV2Config, PinnedPublicKey,
    PolicyEnvelope, SyncRequest, SyncSession, SyncSummary,
};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const TOKEN: &str = "test-token";
const ORG: &str = "org_1";

#[derive(Clone, Copy, Default)]
struct Control {
    fail_sync_once: bool,
    wrong_session_receipt: bool,
    wrong_receipt_hash: bool,
    wrong_receipt_key: bool,
    bad_signature: bool,
    slow_sync: bool,
    bad_policy_signature: bool,
    wrong_sync_response_source_export: bool,
    wrong_reconcile_sync_kind: bool,
    reconcile_pending: bool,
}

#[derive(Clone)]
struct Mock {
    control: Arc<Mutex<Control>>,
    signing_key: Arc<SigningKey>,
    wrong_signing_key: Arc<SigningKey>,
    sync_calls: Arc<AtomicUsize>,
    archive_calls: Arc<AtomicUsize>,
    sync_bodies: Arc<Mutex<Vec<Value>>>,
    archive_bodies: Arc<Mutex<Vec<Value>>>,
    sync_headers: Arc<Mutex<Vec<HeaderMap>>>,
    archive_headers: Arc<Mutex<Vec<HeaderMap>>>,
}

impl Mock {
    fn new() -> Self {
        Self {
            control: Arc::new(Mutex::new(Control::default())),
            signing_key: Arc::new(SigningKey::from_bytes(&[21u8; 32])),
            wrong_signing_key: Arc::new(SigningKey::from_bytes(&[22u8; 32])),
            sync_calls: Arc::new(AtomicUsize::new(0)),
            archive_calls: Arc::new(AtomicUsize::new(0)),
            sync_bodies: Arc::new(Mutex::new(Vec::new())),
            archive_bodies: Arc::new(Mutex::new(Vec::new())),
            sync_headers: Arc::new(Mutex::new(Vec::new())),
            archive_headers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn control(&self) -> Control {
        *self.control.lock().unwrap()
    }

    fn set_control(&self, control: Control) {
        *self.control.lock().unwrap() = control;
    }

    fn pinned(&self) -> PinnedPublicKey {
        PinnedPublicKey::from_base64(&BASE64.encode(self.signing_key.verifying_key().to_bytes()))
            .unwrap()
    }
}

fn hmac_hex(key: &str, message: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(message);
    hex::encode(mac.finalize().into_bytes())
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn check_auth(headers: &HeaderMap, body: &[u8], archive: bool) -> bool {
    if header(headers, "authorization") != format!("Bearer {TOKEN}") {
        return false;
    }
    let timestamp = header(headers, "x-blackbox-timestamp");
    let parsed_ts = match timestamp.parse::<i64>() {
        Ok(value) => value,
        Err(_) => return false,
    };
    if !(1_000_000_000..=4_000_000_000).contains(&parsed_ts) {
        return false;
    }
    let signature = header(headers, "x-blackbox-signature");
    let expected = if archive {
        let key = header(headers, "x-blackbox-idempotency-key");
        let mut message = format!("{timestamp}.{key}.").into_bytes();
        message.extend_from_slice(body);
        hmac_hex(TOKEN, &message)
    } else {
        let mut message = format!("{timestamp}.").into_bytes();
        message.extend_from_slice(body);
        hmac_hex(TOKEN, &message)
    };
    signature == format!("sha256={expected}")
}

#[allow(clippy::too_many_arguments)]
fn receipt(
    key: &SigningKey,
    kind: &str,
    session_id: &str,
    idempotency_key: &str,
    events_digest: Option<&str>,
    chain_head: Option<&str>,
    event_count: i64,
    ciphertext_sha256: Option<&str>,
    plaintext_sha256: Option<&str>,
    source_export_digest: Option<&str>,
    source_export_digest_basis_sha256: Option<&str>,
) -> CloudReceipt {
    let key_id = sha256_hex(&key.verifying_key().to_bytes());
    let created_at_ms = now_ms();
    let receipt_id = if kind == "sync" {
        "rcpt_sync_test"
    } else {
        "rcpt_archive_test"
    };
    let payload = receipt_payload(
        receipt_id,
        kind,
        ORG,
        session_id,
        idempotency_key,
        &key_id,
        created_at_ms,
        events_digest,
        chain_head,
        event_count,
        ciphertext_sha256,
        plaintext_sha256,
        source_export_digest,
        source_export_digest_basis_sha256,
    );
    CloudReceipt {
        receipt_id: receipt_id.to_string(),
        kind: kind.to_string(),
        org_id: ORG.to_string(),
        session_id: session_id.to_string(),
        idempotency_key: idempotency_key.to_string(),
        key_id,
        created_at_ms,
        events_digest: events_digest.map(str::to_string),
        chain_head: chain_head.map(str::to_string),
        event_count,
        ciphertext_sha256: ciphertext_sha256.map(str::to_string),
        plaintext_sha256: plaintext_sha256.map(str::to_string),
        source_export_digest: source_export_digest.map(str::to_string),
        source_export_digest_basis_sha256: source_export_digest_basis_sha256.map(str::to_string),
        payload,
        signature: BASE64.encode(key.sign(payload.as_bytes()).to_bytes()),
        public_key: BASE64.encode(key.verifying_key().to_bytes()),
        algorithm: "ed25519".to_string(),
    }
}

fn source_export_for(ledger: &Ledger, session_id: &str) -> SourceExportAttestation {
    let stats = ledger.session_stats(session_id).unwrap();
    let events = ledger.list_events(session_id, None).unwrap();
    let body = json!({
        "schema": SOURCE_EXPORT_SCHEMA,
        "generated_at_ms": 1_700_000_000_000i64,
        "session": stats.session,
        "events_count": stats.events_count,
        "llm_calls": stats.llm_calls,
        "tool_calls": stats.tool_calls,
        "redacted_count": stats.redacted_count,
        "chain": stats.chain,
    });
    let digest_basis = serde_json::to_string(&body).unwrap();
    let digest = sha256_hex(digest_basis.as_bytes());
    SourceExportAttestation {
        schema: SOURCE_EXPORT_SCHEMA.to_string(),
        digest,
        digest_basis,
        events_digest: events_digest(&events),
    }
}

fn error_response(status: StatusCode) -> Response {
    (
        status,
        Json(json!({"error": {"code": "MOCK", "message": "mock failure"}})),
    )
        .into_response()
}

async fn policy(State(mock): State<Mock>) -> Response {
    let yaml = "profile: balanced\nrules: []\n".to_string();
    let sha256 = sha256_hex(yaml.as_bytes());
    let key_id = sha256_hex(&mock.signing_key.verifying_key().to_bytes());
    let created_at = 1_700_000_000u64;
    let payload =
        policy_signing_payload(POLICY_SCHEMA, ORG, 3, created_at, &key_id, &sha256, &yaml);
    let signature = if mock.control().bad_policy_signature {
        BASE64.encode([0u8; 64])
    } else {
        BASE64.encode(mock.signing_key.sign(payload.as_bytes()).to_bytes())
    };
    Json(json!({
        "org_id": ORG,
        "version": 3,
        "yaml": yaml,
        "sha256": sha256,
        "signature": signature,
        "public_key": BASE64.encode(mock.signing_key.verifying_key().to_bytes()),
        "algorithm": "ed25519",
        "created_at": created_at,
        "schema": POLICY_SCHEMA,
        "key_id": key_id,
    }))
    .into_response()
}

async fn sync(State(mock): State<Mock>, headers: HeaderMap, body: Bytes) -> Response {
    let call = mock.sync_calls.fetch_add(1, Ordering::SeqCst) + 1;
    if !check_auth(&headers, &body, false) {
        return error_response(StatusCode::UNAUTHORIZED);
    }
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return error_response(StatusCode::BAD_REQUEST),
    };
    let idempotency_key = value
        .get("idempotency_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if header(&headers, "x-blackbox-idempotency-key") != idempotency_key {
        return error_response(StatusCode::BAD_REQUEST);
    }
    mock.sync_bodies.lock().unwrap().push(value.clone());
    mock.sync_headers.lock().unwrap().push(headers.clone());
    let control = mock.control();
    if control.fail_sync_once && call == 1 {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if control.slow_sync {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let session_id = value["session"]["id"].as_str().unwrap_or("");
    let events_digest = value["events_digest"].as_str().unwrap_or("");
    let chain_head = value["session"]["chain_head"].as_str().unwrap_or("");
    let event_count = value["events_count"].as_i64().unwrap_or(-1);
    let archive = value["integrity"]["archive"].as_object();
    let ciphertext_sha256 = archive
        .and_then(|a| a.get("ciphertext_sha256"))
        .and_then(Value::as_str);
    let plaintext_sha256 = archive
        .and_then(|a| a.get("plaintext_sha256"))
        .and_then(Value::as_str);
    let signing_key = if control.wrong_receipt_key {
        &mock.wrong_signing_key
    } else {
        &mock.signing_key
    };
    let receipt_session = if control.wrong_session_receipt {
        "s_other"
    } else {
        session_id
    };
    let receipt_digest = if control.wrong_receipt_hash {
        Some("0".repeat(64))
    } else {
        Some(events_digest.to_string())
    };
    let source_export_value = value["integrity"]["source_export"].clone();
    let source_export: SourceExportAttestation =
        serde_json::from_value(source_export_value.clone()).unwrap();
    let source_export_basis_sha256 = sha256_hex(source_export.digest_basis.as_bytes());
    let mut response_source_export = source_export_value;
    if control.wrong_sync_response_source_export {
        response_source_export["digest"] = json!("0".repeat(64));
    }
    let mut receipt = receipt(
        signing_key,
        "sync",
        receipt_session,
        &idempotency_key,
        receipt_digest.as_deref(),
        Some(chain_head),
        event_count,
        ciphertext_sha256,
        plaintext_sha256,
        Some(&source_export.digest),
        Some(&source_export_basis_sha256),
    );
    if control.bad_signature {
        receipt.signature = BASE64.encode([0u8; 64]);
    }
    Json(json!({
        "receipt": receipt,
        "source_export": response_source_export,
        "archive_upload_url": "/v1/sync/archive/s_1",
        "expires_at": now_ms() + 60_000,
    }))
    .into_response()
}

async fn archive(State(mock): State<Mock>, headers: HeaderMap, body: Bytes) -> Response {
    mock.archive_calls.fetch_add(1, Ordering::SeqCst);
    if !check_auth(&headers, &body, true) {
        return error_response(StatusCode::UNAUTHORIZED);
    }
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return error_response(StatusCode::BAD_REQUEST),
    };
    let session_id = value["session_id"].as_str().unwrap_or("");
    let ciphertext_sha256 = value["ciphertext_sha256"].as_str().unwrap_or("");
    let plaintext_sha256 = value["plaintext_sha256"].as_str().unwrap_or("");
    let ciphertext_bytes = value["ciphertext_bytes"].as_u64().unwrap_or(0);
    let plaintext_bytes = value["plaintext_bytes"].as_u64().unwrap_or(0);
    let key_id = value["key_id"].as_str().unwrap_or("");
    let idempotency_key = archive_idempotency_key(session_id, ciphertext_sha256);
    if header(&headers, "x-blackbox-idempotency-key") != idempotency_key
        || header(&headers, "x-blackbox-ciphertext-sha256") != ciphertext_sha256
    {
        return error_response(StatusCode::BAD_REQUEST);
    }
    mock.archive_bodies.lock().unwrap().push(value.clone());
    mock.archive_headers.lock().unwrap().push(headers.clone());
    let receipt = receipt(
        &mock.signing_key,
        "archive",
        session_id,
        &idempotency_key,
        None,
        None,
        0,
        Some(ciphertext_sha256),
        Some(plaintext_sha256),
        None,
        None,
    );
    Json(json!({
        "receipt": receipt,
        "ok": true,
        "session_id": session_id,
        "key": format!("orgs/org_1/sessions/{session_id}/{ciphertext_sha256}.bin"),
        "key_id": key_id,
        "size": ciphertext_bytes,
        "ciphertext_bytes": ciphertext_bytes,
        "plaintext_bytes": plaintext_bytes,
        "ciphertext_sha256": ciphertext_sha256,
        "plaintext_sha256": plaintext_sha256,
        "etag": "mock-etag",
        "retention_until": "2033-01-01T00:00:00.000Z",
        "retention_years": 7,
        "retention": {"years": 7, "mode": "WORM"}
    }))
    .into_response()
}

async fn reconcile(State(mock): State<Mock>, headers: HeaderMap) -> Response {
    if !check_auth(&headers, &[], false) {
        return error_response(StatusCode::UNAUTHORIZED);
    }
    let body = mock.sync_bodies.lock().unwrap().last().cloned();
    let Some(body) = body else {
        return error_response(StatusCode::NOT_FOUND);
    };
    let idempotency_key = body["idempotency_key"].as_str().unwrap_or("");
    let control = mock.control();
    let source_export: SourceExportAttestation =
        serde_json::from_value(body["integrity"]["source_export"].clone()).unwrap();
    let source_export_basis_sha256 = sha256_hex(source_export.digest_basis.as_bytes());
    let sync_receipt = receipt(
        &mock.signing_key,
        if control.wrong_reconcile_sync_kind {
            "archive"
        } else {
            "sync"
        },
        body["session"]["id"].as_str().unwrap_or(""),
        idempotency_key,
        body["events_digest"].as_str(),
        body["session"]["chain_head"].as_str(),
        body["events_count"].as_i64().unwrap_or(-1),
        body["integrity"]["archive"]["ciphertext_sha256"].as_str(),
        body["integrity"]["archive"]["plaintext_sha256"].as_str(),
        Some(&source_export.digest),
        Some(&source_export_basis_sha256),
    );
    let archive_receipt = body["integrity"]["archive"]
        .as_object()
        .and_then(|archive| {
            if control.reconcile_pending {
                return None;
            }
            let ciphertext_sha256 = archive
                .get("ciphertext_sha256")
                .and_then(Value::as_str)
                .unwrap_or("");
            let archive_idem = archive_idempotency_key(
                body["session"]["id"].as_str().unwrap_or(""),
                ciphertext_sha256,
            );
            Some(receipt(
                &mock.signing_key,
                "archive",
                body["session"]["id"].as_str().unwrap_or(""),
                &archive_idem,
                None,
                None,
                0,
                Some(ciphertext_sha256),
                archive.get("plaintext_sha256").and_then(Value::as_str),
                None,
                None,
            ))
        });
    let archive_status = if control.reconcile_pending {
        "pending"
    } else {
        "complete"
    };
    Json(json!({
        "status": archive_status,
        "audit_status": "verified",
        "archive_status": archive_status,
        "session_id": body["session"]["id"].as_str().unwrap_or(""),
        "org_id": ORG,
        "chain_valid": true,
        "event_count": body["events_count"],
        "events_digest": body["events_digest"],
        "chain_head": body["session"]["chain_head"],
        "receipt": sync_receipt.clone(),
        "sync_receipt": sync_receipt,
        "archive_receipt": archive_receipt,
        "archive": {
            "status": archive_status,
            "receipt_id": archive_receipt.as_ref().map(|r| r.receipt_id.clone()),
            "key_id": body["integrity"]["archive"]["key_id"],
            "ciphertext_sha256": body["integrity"]["archive"]["ciphertext_sha256"],
            "ciphertext_bytes": body["integrity"]["archive"]["ciphertext_bytes"],
            "plaintext_sha256": body["integrity"]["archive"]["plaintext_sha256"],
            "plaintext_bytes": body["integrity"]["archive"]["plaintext_bytes"],
            "upload_url": "/v1/sync/archive/s_1",
            "expires_at": now_ms() + 60_000
        }
    }))
    .into_response()
}

async fn start_mock() -> (String, Mock) {
    let mock = Mock::new();
    let router = Router::new()
        .route("/v1/policies/latest", get(policy))
        .route("/v1/sync/session", post(sync))
        .route("/v1/sync/session/{id}", get(reconcile))
        .route("/v1/sync/archive/{id}", put(archive))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), mock)
}

fn client(base_url: &str, mock: &Mock, timeout_ms: u64, retries: u32) -> CloudV2Client {
    let cfg = CloudV2Config::new(
        base_url,
        TOKEN,
        mock.pinned(),
        Some(ORG.to_string()),
        Duration::from_millis(timeout_ms),
        retries,
    )
    .unwrap()
    .with_retry_delays(Duration::from_millis(1), Duration::from_millis(2));
    CloudV2Client::new(cfg).unwrap()
}

fn ledger_with_events() -> (tempfile::TempDir, Ledger, String) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(dir.path()).unwrap();
    ledger
        .create_session("s_1", "mock", "/tmp/workspace", "policyhash", Some(1))
        .unwrap();
    ledger
        .append_event(
            NewEvent::new("s_1", "tool_call")
                .tool_name("shell.exec")
                .payload(json!({"command": "echo [REDACTED:SECRET:abc]"}))
                .redacted_count(1)
                .usage(10, 5, 0.01)
                .ts_ms(2),
        )
        .unwrap();
    ledger
        .append_event(
            NewEvent::new("s_1", "llm_call")
                .provider("openai")
                .model("gpt-test")
                .payload(json!({"text": "redacted"}))
                .usage(20, 10, 0.02)
                .ts_ms(3),
        )
        .unwrap();
    ledger.end_session("s_1", "completed", Some(4)).unwrap();
    (dir, ledger, "s_1".to_string())
}

fn archive_for(ledger: &Ledger, session_id: &str) -> (ArchiveEnvelope, Vec<u8>) {
    let key = ArchiveKey::from_base64(&BASE64.encode([5u8; 32])).unwrap();
    let stats = ledger.session_stats(session_id).unwrap();
    let events = ledger.list_events(session_id, None).unwrap();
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
        chain_head: stats.chain.head_hash.clone(),
        policy_hash: stats.session.policy_hash.clone(),
    };
    let digest = events_digest(&events);
    let plaintext = build_archive_plaintext(&session, &summary, &events, &digest).unwrap();
    let envelope =
        encrypt_archive_with_nonce(&plaintext, session_id, &key, [8u8; 12], 1_700_000_000_000)
            .unwrap();
    let raw = serde_json::to_vec(&envelope).unwrap();
    (envelope, raw)
}

fn sync_request(
    ledger: &Ledger,
    session_id: &str,
    archive: Option<&ArchiveEnvelope>,
) -> SyncRequest {
    let source_export = source_export_for(ledger, session_id);
    build_sync_request(ledger, session_id, archive, &source_export).unwrap()
}

#[test]
fn sync_accepts_global_event_sequence_across_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(dir.path()).unwrap();
    ledger
        .create_session("s_first", "mock", "/tmp/workspace", "policyhash", Some(1))
        .unwrap();
    ledger
        .append_event(
            NewEvent::new("s_first", "tool_call")
                .payload(json!({"n": 1}))
                .ts_ms(2),
        )
        .unwrap();
    ledger
        .create_session("s_second", "mock", "/tmp/workspace", "policyhash", Some(1))
        .unwrap();
    ledger
        .append_event(
            NewEvent::new("s_second", "llm_call")
                .payload(json!({"n": 2}))
                .ts_ms(3),
        )
        .unwrap();
    let request = sync_request(&ledger, "s_second", None);
    assert_eq!(request.events[0].seq, 2);
    request.verify_self_consistency().unwrap();
}

#[tokio::test]
async fn policy_fetch_verifies_signature_and_sha256() {
    let (base_url, mock) = start_mock().await;
    let client = client(&base_url, &mock, 1_000, 0);
    let policy = client.fetch_policy().await.unwrap();
    assert_eq!(policy.envelope.org_id, ORG);
    assert_eq!(policy.envelope.version, 3);
    assert_eq!(
        policy.payload_sha256,
        sha256_hex(policy.envelope.yaml.as_bytes())
    );
    assert_eq!(policy.key_id, mock.pinned().key_id);

    mock.set_control(Control {
        bad_policy_signature: true,
        ..Control::default()
    });
    assert!(client.fetch_policy().await.is_err());
}

#[tokio::test]
async fn policy_response_shape_is_exact() {
    let (_base_url, mock) = start_mock().await;
    let yaml = "profile: balanced\n".to_string();
    let sha256 = sha256_hex(yaml.as_bytes());
    let key_id = sha256_hex(&mock.signing_key.verifying_key().to_bytes());
    let payload = policy_signing_payload(POLICY_SCHEMA, ORG, 1, 1, &key_id, &sha256, &yaml);
    let signature = BASE64.encode(mock.signing_key.sign(payload.as_bytes()).to_bytes());
    let value = json!({
        "org_id": ORG,
        "version": 1,
        "yaml": yaml,
        "sha256": sha256,
        "signature": signature,
        "public_key": BASE64.encode(mock.signing_key.verifying_key().to_bytes()),
        "algorithm": "ed25519",
        "created_at": 1u64,
        "schema": POLICY_SCHEMA,
        "key_id": key_id,
    });
    let parsed: PolicyEnvelope = serde_json::from_value(value).unwrap();
    assert!(parsed.verify(&mock.pinned()).is_ok());
}

#[tokio::test]
async fn sync_body_headers_and_receipt_are_verified() {
    let (_dir, ledger, session_id) = ledger_with_events();
    let request = sync_request(&ledger, &session_id, None);
    assert_eq!(request.integrity.schema, SYNC_SCHEMA);
    assert_eq!(request.events_count, 2);
    assert_eq!(request.events.len(), 2);
    assert!(request.summary.events_count == 2);
    assert!(!request.summary.policy_hash.is_empty());
    assert_eq!(
        request.idempotency_key,
        sync_idempotency_key(&session_id, &request.events_digest, None)
    );
    let source_basis_sha256 = sha256_hex(request.integrity.source_export.digest_basis.as_bytes());
    assert_eq!(request.integrity.source_export.digest, source_basis_sha256);

    let (base_url, mock) = start_mock().await;
    let client = client(&base_url, &mock, 1_000, 0);
    let (response, _) = client.sync(&request).await.unwrap();
    assert_eq!(response.receipt.kind, "sync");
    assert_eq!(response.receipt.session_id, session_id);
    assert_eq!(response.receipt.idempotency_key, request.idempotency_key);
    assert_eq!(
        response.receipt.source_export_digest.as_deref(),
        Some(request.integrity.source_export.digest.as_str())
    );
    assert_eq!(
        response
            .receipt
            .source_export_digest_basis_sha256
            .as_deref(),
        Some(sha256_hex(request.integrity.source_export.digest_basis.as_bytes()).as_str())
    );
    assert_eq!(response.source_export, request.integrity.source_export);
    assert_eq!(mock.sync_calls.load(Ordering::SeqCst), 1);

    let bodies = mock.sync_bodies.lock().unwrap();
    let body = &bodies[0];
    assert_eq!(body["events_count"], 2);
    assert_eq!(body["integrity"]["schema"], "blackbox.sync.v2");
    assert_eq!(
        body["events"][0]["payload_json"],
        "{\"command\":\"echo [REDACTED:SECRET:abc]\"}"
    );
    drop(bodies);
    let headers = mock.sync_headers.lock().unwrap();
    assert_eq!(
        headers[0]
            .get("x-blackbox-idempotency-key")
            .and_then(|v| v.to_str().ok()),
        Some(request.idempotency_key.as_str())
    );
}

#[tokio::test]
async fn sync_fails_closed_on_wrong_session_receipt_hash_and_key() {
    let (_dir, ledger, session_id) = ledger_with_events();
    let request = sync_request(&ledger, &session_id, None);
    let (base_url, mock) = start_mock().await;
    let client = client(&base_url, &mock, 1_000, 0);

    mock.set_control(Control {
        wrong_session_receipt: true,
        ..Control::default()
    });
    assert!(client.sync(&request).await.is_err());

    mock.set_control(Control {
        wrong_receipt_hash: true,
        ..Control::default()
    });
    assert!(client.sync(&request).await.is_err());

    mock.set_control(Control {
        wrong_receipt_key: true,
        ..Control::default()
    });
    assert!(client.sync(&request).await.is_err());

    mock.set_control(Control {
        bad_signature: true,
        ..Control::default()
    });
    assert!(client.sync(&request).await.is_err());

    mock.set_control(Control {
        wrong_sync_response_source_export: true,
        ..Control::default()
    });
    assert!(client.sync(&request).await.is_err());
}

#[test]
fn source_export_attestation_must_be_self_consistent() {
    let (_dir, ledger, session_id) = ledger_with_events();
    let source = source_export_for(&ledger, &session_id);

    let mut negative_generated_at = source.clone();
    let mut basis: Value = serde_json::from_str(&negative_generated_at.digest_basis).unwrap();
    basis["generated_at_ms"] = json!(-1);
    negative_generated_at.digest_basis = serde_json::to_string(&basis).unwrap();
    negative_generated_at.digest = sha256_hex(negative_generated_at.digest_basis.as_bytes());
    assert!(build_sync_request(&ledger, &session_id, None, &negative_generated_at).is_err());

    let mut request = sync_request(&ledger, &session_id, None);
    request.integrity.source_export.digest = "0".repeat(64);
    assert!(request.verify_self_consistency().is_err());

    let mut request = sync_request(&ledger, &session_id, None);
    request.integrity.source_export.events_digest = "0".repeat(64);
    assert!(request.verify_self_consistency().is_err());
}

#[tokio::test]
async fn retries_reuse_idempotency_and_timeouts_are_bounded() {
    let (_dir, ledger, session_id) = ledger_with_events();
    let request = sync_request(&ledger, &session_id, None);
    let (base_url, mock) = start_mock().await;
    let untenanted_cfg = CloudV2Config::new(
        &base_url,
        TOKEN,
        mock.pinned(),
        None,
        Duration::from_secs(1),
        0,
    )
    .unwrap();
    let untenanted = CloudV2Client::new(untenanted_cfg).unwrap();
    assert!(untenanted.sync(&request).await.is_err());
    assert_eq!(mock.sync_calls.load(Ordering::SeqCst), 0);

    mock.set_control(Control {
        fail_sync_once: true,
        ..Control::default()
    });
    let client = client(&base_url, &mock, 1_000, 2);
    client.sync(&request).await.unwrap();
    assert!(mock.sync_calls.load(Ordering::SeqCst) >= 2);
    let bodies = mock.sync_bodies.lock().unwrap();
    assert!(bodies
        .iter()
        .all(|body| body["idempotency_key"] == request.idempotency_key));
    drop(bodies);

    mock.set_control(Control {
        slow_sync: true,
        ..Control::default()
    });
    let timeout_client = client(&base_url, &mock, 50, 0);
    let started = std::time::Instant::now();
    assert!(timeout_client.sync(&request).await.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn archive_receipt_payload_keeps_legacy_shape() {
    let payload = receipt_payload(
        "rcpt_archive_test",
        "archive",
        ORG,
        "s_1",
        "idempotency",
        "key",
        1,
        None,
        None,
        0,
        Some("ciphertext"),
        Some("plaintext"),
        None,
        None,
    );
    assert_eq!(
        payload,
        "blackbox.cloud.receipt.v1\nrcpt_archive_test\narchive\norg_1\ns_1\nidempotency\nkey\n1\n\n\n0\nciphertext\nplaintext"
    );
    assert_eq!(payload.lines().count(), 13);
}

#[tokio::test]
async fn reconcile_rejects_sync_receipt_with_wrong_kind() {
    let (_dir, ledger, session_id) = ledger_with_events();
    let (envelope, _raw) = archive_for(&ledger, &session_id);
    let request = sync_request(&ledger, &session_id, Some(&envelope));
    let (base_url, mock) = start_mock().await;
    let client = client(&base_url, &mock, 1_000, 0);
    client.sync(&request).await.unwrap();

    mock.set_control(Control {
        wrong_reconcile_sync_kind: true,
        ..Control::default()
    });
    let (reconcile, _) = client.reconcile(&session_id).await.unwrap();
    assert!(client
        .verify_reconcile(&session_id, &reconcile, Some(&request), Some(&envelope))
        .is_err());

    mock.set_control(Control {
        reconcile_pending: true,
        ..Control::default()
    });
    let (reconcile, _) = client.reconcile(&session_id).await.unwrap();
    assert!(reconcile.archive_receipt.is_none());
    assert_eq!(reconcile.archive_status.as_deref(), Some("pending"));
    client
        .verify_reconcile(&session_id, &reconcile, Some(&request), Some(&envelope))
        .unwrap();
}

#[tokio::test]
async fn archive_encryption_upload_and_tamper_detection() {
    let (_dir, ledger, session_id) = ledger_with_events();
    let (envelope, raw) = archive_for(&ledger, &session_id);
    assert!(envelope.ciphertext_bytes as usize > envelope.plaintext_bytes as usize);
    assert_eq!(
        envelope.ciphertext_sha256,
        sha256_hex(&BASE64.decode(&envelope.ciphertext).unwrap())
    );

    let request = sync_request(&ledger, &session_id, Some(&envelope));
    assert_eq!(
        request.integrity.archive.as_ref().unwrap().key_id,
        envelope.key_id
    );
    let (base_url, mock) = start_mock().await;
    let client = client(&base_url, &mock, 1_000, 0);
    let (sync_response, _) = client.sync(&request).await.unwrap();
    let upload_url = sync_response.archive_upload_url.as_deref().unwrap();
    let (archive_response, _) = client
        .upload_archive(
            upload_url,
            sync_response.expires_at,
            &envelope,
            &raw,
            &ArchiveKey::from_base64(&BASE64.encode([5u8; 32])).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(archive_response.receipt.kind, "archive");
    assert_eq!(mock.archive_calls.load(Ordering::SeqCst), 1);
    let archive_body = &mock.archive_bodies.lock().unwrap()[0];
    assert!(archive_body["ciphertext"].as_str().unwrap_or("").len() > 16);
    assert!(archive_body["nonce"].as_str().unwrap_or("").len() >= 16);
    assert_eq!(archive_body["session_id"], session_id);
    let archive_headers = mock.archive_headers.lock().unwrap();
    assert_eq!(
        header(&archive_headers[0], "x-blackbox-ciphertext-sha256"),
        envelope.ciphertext_sha256
    );

    let mut tampered = envelope.clone();
    let mut ciphertext = BASE64.decode(&tampered.ciphertext).unwrap();
    ciphertext[0] ^= 1;
    tampered.ciphertext = BASE64.encode(ciphertext);
    let tampered_raw = serde_json::to_vec(&tampered).unwrap();
    assert!(client
        .upload_archive(
            upload_url,
            sync_response.expires_at,
            &tampered,
            &tampered_raw,
            &ArchiveKey::from_base64(&BASE64.encode([5u8; 32])).unwrap(),
        )
        .await
        .is_err());
}

#[tokio::test]
async fn wrong_tenant_and_reconcile_are_verified() {
    let (_dir, ledger, session_id) = ledger_with_events();
    let (envelope, _raw) = archive_for(&ledger, &session_id);
    let request = sync_request(&ledger, &session_id, Some(&envelope));
    let (base_url, mock) = start_mock().await;

    let wrong_tenant_cfg = CloudV2Config::new(
        &base_url,
        TOKEN,
        mock.pinned(),
        Some("org_other".to_string()),
        Duration::from_secs(1),
        0,
    )
    .unwrap();
    let wrong_tenant = CloudV2Client::new(wrong_tenant_cfg).unwrap();
    assert!(wrong_tenant.sync(&request).await.is_err());

    let client = client(&base_url, &mock, 1_000, 0);
    client.sync(&request).await.unwrap();
    let (reconcile, _) = client.reconcile(&session_id).await.unwrap();
    client
        .verify_reconcile(&session_id, &reconcile, Some(&request), Some(&envelope))
        .unwrap();
    assert!(reconcile.upload_url().is_some());
}

#[test]
fn archive_key_is_required_and_outbox_path_is_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let session_id = "s_1";
    let first = bbox_proxy::cloud::archive::archive_path(dir.path(), session_id).unwrap();
    let second = bbox_proxy::cloud::archive::archive_path(dir.path(), session_id).unwrap();
    assert_eq!(first, second);
    assert!(first.ends_with("cloud-outbox/s_1/archive.json"));
    assert!(bbox_proxy::cloud::archive::archive_path(dir.path(), "../escape").is_err());
    assert!(bbox_proxy::cloud::archive::archive_path(dir.path(), "..").is_err());
    assert!(ArchiveKey::from_base64("").is_err());
    assert!(ArchiveKey::from_base64(&BASE64.encode([1u8; 31])).is_err());
    assert!(ArchiveKey::from_base64(&BASE64.encode([1u8; 32])).is_ok());
}
