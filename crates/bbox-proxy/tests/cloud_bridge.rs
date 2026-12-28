// SPDX-License-Identifier: Apache-2.0
//! Tests for the optional cloud approval bridge against a mock HTTP server that
//! mirrors the `blackbox-cloud` `/v1/approvals/*` API shapes.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bbox_core::{now_ms, Approval, Ledger, NewApproval};
use bbox_proxy::cloud::{
    apply_remote_approval, dispatch_approval, validate_remote_approval, CloudConfig,
};
use bytes::Bytes;
use serde_json::{json, Value};

#[derive(Clone)]
struct CloudMock {
    requests: Arc<Mutex<Vec<Value>>>,
    auth_headers: Arc<Mutex<Vec<String>>>,
    wait_calls: Arc<AtomicUsize>,
    mode: &'static str,
    expires_at_ms: Arc<Mutex<i64>>,
}

async fn cloud_request(State(mock): State<CloudMock>, headers: HeaderMap, body: Bytes) -> Response {
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    *mock.auth_headers.lock().unwrap() = vec![headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()];
    let id = value
        .get("approval_id")
        .and_then(Value::as_str)
        .unwrap_or("apr_missing")
        .to_string();
    mock.requests.lock().unwrap().push(value.clone());
    let expires_at_ms = value
        .get("expires_at_ms")
        .and_then(Value::as_i64)
        .unwrap_or_else(|| now_ms() + 30_000);
    *mock.expires_at_ms.lock().unwrap() = expires_at_ms;
    (
        StatusCode::CREATED,
        Json(json!({"id": id, "status": "pending", "expires_at_ms": expires_at_ms})),
    )
        .into_response()
}

async fn cloud_wait(
    State(mock): State<CloudMock>,
    Path(id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let call = mock.wait_calls.fetch_add(1, Ordering::SeqCst);
    let expires_at_ms = *mock.expires_at_ms.lock().unwrap();
    let session_id = query
        .get("session_id")
        .map(String::as_str)
        .unwrap_or("s_cloud");
    if session_id != "s_cloud" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "session mismatch"})),
        )
            .into_response();
    }
    match mock.mode {
        "approve" if call >= 1 => Json(json!({
            "id": id,
            "session_id": "s_cloud",
            "status": "approved",
            "decision": "allow_once",
            "decided_by": "discord:button",
            "decided_at": now_ms(),
            "expires_at_ms": expires_at_ms,
            "halt": false
        }))
        .into_response(),
        "timed_out" => Json(json!({
            "id": id,
            "session_id": "s_cloud",
            "status": "timed_out",
            "decision": "deny",
            "decided_by": Value::Null,
            "decided_at": now_ms(),
            "expires_at_ms": expires_at_ms,
            "halt": false
        }))
        .into_response(),
        _ => Json(json!({
            "id": id,
            "session_id": "s_cloud",
            "status": "pending",
            "decision": Value::Null,
            "decided_by": Value::Null,
            "decided_at": Value::Null,
            "expires_at_ms": expires_at_ms,
            "halt": false
        }))
        .into_response(),
    }
}

async fn start_cloud_mock(mode: &'static str) -> (String, CloudMock) {
    let mock = CloudMock {
        requests: Arc::new(Mutex::new(Vec::new())),
        auth_headers: Arc::new(Mutex::new(Vec::new())),
        wait_calls: Arc::new(AtomicUsize::new(0)),
        mode,
        expires_at_ms: Arc::new(Mutex::new(now_ms() + 30_000)),
    };
    let router = Router::new()
        .route("/v1/approvals/request", post(cloud_request))
        .route("/v1/approvals/{id}/wait", get(cloud_wait))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), mock)
}

fn pending_approval(id: &str, ledger: &Ledger, session_id: &str) -> Approval {
    let ts = now_ms();
    ledger
        .create_approval(&NewApproval {
            id: id.to_string(),
            session_id: session_id.to_string(),
            ts_ms: ts,
            expires_at_ms: ts + 30_000,
            tool_name: "shell.exec".to_string(),
            summary: "shell.exec {\"command\":\"rm -rf ./sandbox-prod\"}".to_string(),
            risk_reason: "Destructive or irreversible shell command".to_string(),
            payload_json: "{\"command\":\"rm -rf ./sandbox-prod\"}".to_string(),
            rule_name: Some("destructive_shell_gate".to_string()),
        })
        .unwrap()
}

#[tokio::test]
async fn cloud_decision_is_mirrored_to_local_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path()).unwrap());
    ledger
        .create_session("s_cloud", "mock", "/tmp", "hash", Some(now_ms()))
        .unwrap();
    let approval = pending_approval("apr_cloud_ok", &ledger, "s_cloud");

    let (base_url, mock) = start_cloud_mock("approve").await;
    let cfg = CloudConfig {
        base_url,
        token: "test-token".to_string(),
    };
    tokio::time::timeout(
        Duration::from_secs(5),
        dispatch_approval(cfg, approval.clone(), ledger.clone(), true),
    )
    .await
    .expect("dispatch_approval timed out");

    let local = ledger.get_approval("apr_cloud_ok").unwrap().unwrap();
    assert_eq!(local.status, "approved");
    assert_eq!(local.decision.as_deref(), Some("allow_once"));
    assert_eq!(local.decided_by.as_deref(), Some("cloud:discord:button"));
    assert!(local.decided_at_ms.is_some());

    let requests = mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let sent = &requests[0];
    assert_eq!(sent["approval_id"], "apr_cloud_ok");
    assert_eq!(sent["session_id"], "s_cloud");
    assert_eq!(sent["tool_name"], "shell.exec");
    assert_eq!(sent["rule_name"], "destructive_shell_gate");
    assert_eq!(sent["requested_by"], "blackbox-cli");
    assert_eq!(sent["summary"], approval.summary);
    assert_eq!(sent["payload_json"], approval.payload_json);
    assert_eq!(sent["risk_reason"], approval.risk_reason);
    assert_eq!(sent["expires_at_ms"], approval.expires_at_ms);
    assert_eq!(mock.auth_headers.lock().unwrap()[0], "Bearer test-token");
    assert!(mock.wait_calls.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn cloud_timeout_fails_closed_and_denies_locally() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path()).unwrap());
    ledger
        .create_session("s_cloud", "mock", "/tmp", "hash", Some(now_ms()))
        .unwrap();
    let approval = pending_approval("apr_cloud_to", &ledger, "s_cloud");

    let (base_url, mock) = start_cloud_mock("timed_out").await;
    let cfg = CloudConfig {
        base_url,
        token: "test-token".to_string(),
    };
    tokio::time::timeout(
        Duration::from_secs(5),
        dispatch_approval(cfg, approval, ledger.clone(), true),
    )
    .await
    .expect("dispatch_approval timed out");

    let local = ledger.get_approval("apr_cloud_to").unwrap().unwrap();
    assert_eq!(local.status, "timed_out");
    assert_eq!(local.decision.as_deref(), Some("deny"));
    assert_eq!(local.decided_by.as_deref(), Some("timeout"));
    assert_eq!(mock.wait_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cloud_timeout_can_fail_open_when_policy_allows_it() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path()).unwrap());
    ledger
        .create_session("s_cloud", "mock", "/tmp", "hash", Some(now_ms()))
        .unwrap();
    let approval = pending_approval("apr_cloud_to_open", &ledger, "s_cloud");

    let (base_url, mock) = start_cloud_mock("timed_out").await;
    let cfg = CloudConfig {
        base_url,
        token: "test-token".to_string(),
    };
    tokio::time::timeout(
        Duration::from_secs(5),
        dispatch_approval(cfg, approval, ledger.clone(), false),
    )
    .await
    .expect("dispatch_approval timed out");

    let local = ledger.get_approval("apr_cloud_to_open").unwrap().unwrap();
    assert_eq!(local.status, "approved");
    assert_eq!(local.decision.as_deref(), Some("allow_once"));
    assert_eq!(local.decided_by.as_deref(), Some("timeout-fail-open"));
    assert_eq!(mock.wait_calls.load(Ordering::SeqCst), 1);

    // Independent deterministic proof of the policy branch, including the
    // caller-controlled fail-open/fail-closed switch and persisted audit actor.
    let direct = pending_approval("apr_timeout_direct", &ledger, "s_cloud");
    let state = json!({
        "id": direct.id,
        "session_id": direct.session_id,
        "status": "timed_out",
        "decision": "deny",
        "decided_by": Value::Null,
        "decided_at": now_ms(),
        "expires_at_ms": direct.expires_at_ms,
        "halt": false
    });
    let remote = validate_remote_approval(&direct, &state).unwrap();
    assert!(apply_remote_approval(&ledger, &direct, &remote, false));
    local = ledger.get_approval("apr_timeout_direct").unwrap().unwrap();
    assert_eq!(local.status, "approved");
    assert_eq!(local.decision.as_deref(), Some("allow_once"));
    assert_eq!(local.decided_by.as_deref(), Some("timeout-fail-open"));

    let direct_closed = pending_approval("apr_timeout_closed", &ledger, "s_cloud");
    let state_closed = json!({
        "id": direct_closed.id,
        "session_id": direct_closed.session_id,
        "status": "timed_out",
        "decision": "deny",
        "decided_by": Value::Null,
        "decided_at": now_ms(),
        "expires_at_ms": direct_closed.expires_at_ms,
        "halt": false
    });
    let remote_closed = validate_remote_approval(&direct_closed, &state_closed).unwrap();
    assert!(apply_remote_approval(
        &ledger,
        &direct_closed,
        &remote_closed,
        true
    ));
    local = ledger.get_approval("apr_timeout_closed").unwrap().unwrap();
    assert_eq!(local.status, "timed_out");
    assert_eq!(local.decision.as_deref(), Some("deny"));
    assert_eq!(local.decided_by.as_deref(), Some("timeout"));
}

#[test]
fn remote_approval_validation_rejects_wrong_session_and_contradictions() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(dir.path()).unwrap();
    ledger
        .create_session("s_cloud", "mock", "/tmp", "hash", Some(now_ms()))
        .unwrap();
    let approval = pending_approval("apr_validate", &ledger, "s_cloud");

    let mut wrong_session = json!({
        "id": "apr_validate",
        "session_id": "s_other",
        "status": "approved",
        "decision": "allow_once",
        "decided_by": "discord",
        "expires_at_ms": approval.expires_at_ms,
    });
    assert!(validate_remote_approval(&approval, &wrong_session).is_none());
    wrong_session["session_id"] = json!("s_cloud");
    let valid = validate_remote_approval(&approval, &wrong_session).unwrap();
    assert_eq!(valid.decision, "allow_once");
    assert!(apply_remote_approval(&ledger, &approval, &valid, true));

    let second = pending_approval("apr_validate_2", &ledger, "s_cloud");
    let contradictory = json!({
        "id": "apr_validate_2",
        "session_id": "s_cloud",
        "status": "denied",
        "decision": "allow_once",
        "decided_by": "attacker",
        "expires_at_ms": second.expires_at_ms,
    });
    assert!(validate_remote_approval(&second, &contradictory).is_none());

    let wrong_expiry = json!({
        "id": "apr_validate_2",
        "session_id": "s_cloud",
        "status": "timed_out",
        "decision": "deny",
        "decided_by": "timeout",
        "expires_at_ms": second.expires_at_ms + 1,
    });
    assert!(validate_remote_approval(&second, &wrong_expiry).is_none());

    let timeout = json!({
        "id": "apr_validate_2",
        "session_id": "s_cloud",
        "status": "timed_out",
        "decision": "deny",
        "decided_by": "timeout",
        "expires_at_ms": second.expires_at_ms,
    });
    let timeout = validate_remote_approval(&second, &timeout).unwrap();
    assert_eq!(timeout.status, "timed_out");
    assert!(apply_remote_approval(&ledger, &second, &timeout, true));
    let local = ledger.get_approval("apr_validate_2").unwrap().unwrap();
    assert_eq!(local.status, "timed_out");
    assert_eq!(local.decided_by.as_deref(), Some("timeout"));
}

#[tokio::test]
async fn cloud_dispatch_skips_already_decided_or_expired_approvals() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path()).unwrap());
    ledger
        .create_session("s_cloud", "mock", "/tmp", "hash", Some(now_ms()))
        .unwrap();
    let approval = pending_approval("apr_cloud_skip", &ledger, "s_cloud");
    ledger
        .decide_approval("apr_cloud_skip", "deny", "local-ui", false)
        .unwrap();

    let (base_url, mock) = start_cloud_mock("approve").await;
    let cfg = CloudConfig {
        base_url,
        token: "test-token".to_string(),
    };
    dispatch_approval(cfg, approval, ledger.clone(), true).await;
    assert!(mock.requests.lock().unwrap().is_empty());
    assert_eq!(mock.wait_calls.load(Ordering::SeqCst), 0);
    let local = ledger.get_approval("apr_cloud_skip").unwrap().unwrap();
    assert_eq!(local.decided_by.as_deref(), Some("local-ui"));
}
