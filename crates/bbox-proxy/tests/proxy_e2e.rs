// SPDX-License-Identifier: Apache-2.0
//! End-to-end proxy tests with mock streaming / JSON upstream LLM servers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bbox_core::{EventRecord, PolicyAction};
use bbox_policy::PolicyConfig;
use bbox_proxy::{proxy_router, ProxyState, RuntimeOptions};
use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::sync::{mpsc, Notify};
use tokio_stream::wrappers::ReceiverStream;

const FAKE_STRIPE: &str = "sk_live_DEMO_DO_NOT_USE_998877";
const FAKE_AWS: &str = "AKIAIOSFODNN7EXAMPLE";
const FAKE_GITHUB: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";

async fn start_mock(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

async fn start_proxy(state: ProxyState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = proxy_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn balanced_options(home: &std::path::Path, upstream: String) -> RuntimeOptions {
    let mut overrides = HashMap::new();
    overrides.insert("openai".to_string(), upstream);
    RuntimeOptions {
        home: Some(home.to_path_buf()),
        workspace_root: home.to_path_buf(),
        harness: "test".to_string(),
        policy_config: Some(PolicyConfig::preset("balanced").unwrap()),
        budget_override: Some(5.0),
        upstream_overrides: overrides,
        ..RuntimeOptions::default()
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap()
}

async fn read_json(resp: reqwest::Response) -> Value {
    let text = resp.text().await.unwrap();
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid JSON response ({e}): {text}"))
}

async fn wait_for_event(state: &ProxyState, kind: &str, decision: Option<&str>) -> EventRecord {
    for _ in 0..160 {
        let events = state.ledger.list_events(&state.session_id, None).unwrap();
        if let Some(found) = events
            .into_iter()
            .find(|e| e.kind == kind && decision.map(|d| e.decision == d).unwrap_or(true))
        {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("event kind={kind} decision={decision:?} was not recorded in time");
}

// ---------------------------------------------------------------------------
// 1. Streaming SSE pass-through + DLP + ledger chain
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct GatedMock {
    captured: Arc<Mutex<Option<String>>>,
    gate: Arc<Notify>,
}

async fn gated_sse_handler(State(mock): State<GatedMock>, body: Bytes) -> Response {
    let text = String::from_utf8_lossy(&body).to_string();
    *mock.captured.lock().unwrap() = Some(text);
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let gate = mock.gate.clone();
    tokio::spawn(async move {
        let first = concat!(
            "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4o\",",
            "\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hello\"},\"finish_reason\":null}]}\n\n"
        );
        let _ = tx.send(Ok(Bytes::from(first))).await;
        // Wait for the test to prove the first chunk already reached the client.
        gate.notified().await;
        let second = concat!(
            "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4o\",",
            "\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],",
            "\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500}}\n\n"
        );
        let _ = tx.send(Ok(Bytes::from(second))).await;
        let _ = tx.send(Ok(Bytes::from("data: [DONE]\n\n"))).await;
    });
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap()
}

#[tokio::test]
async fn streaming_sse_is_forwarded_immediately_redacted_and_metered() {
    let dir = tempfile::tempdir().unwrap();
    let mock_state = GatedMock {
        captured: Arc::new(Mutex::new(None)),
        gate: Arc::new(Notify::new()),
    };
    let captured = mock_state.captured.clone();
    let gate = mock_state.gate.clone();
    let upstream = start_mock(
        Router::new()
            .route("/v1/chat/completions", post(gated_sse_handler))
            .with_state(mock_state),
    )
    .await;

    let state = ProxyState::new(balanced_options(dir.path(), upstream)).unwrap();
    let session_id = state.session_id.clone();
    let proxy = start_proxy(state.clone()).await;
    let http = client();

    let request_body = json!({
        "model": "gpt-4o",
        "stream": true,
        "messages": [{
            "role": "user",
            "content": format!("deploy with {FAKE_STRIPE} and {FAKE_AWS}")
        }]
    })
    .to_string();

    let resp = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(request_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(content_type.contains("text/event-stream"), "{content_type}");

    let mut stream = resp.bytes_stream();
    // The mock is still blocked on the gate: if the first event arrives now,
    // the proxy is genuinely streaming rather than buffering the response.
    let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("first SSE chunk timed out (proxy buffered the stream?)")
        .expect("stream ended before the first chunk")
        .expect("chunk error");
    let first_text = String::from_utf8_lossy(&first).to_string();
    assert!(first_text.contains("Hello"), "{first_text}");
    assert!(!first_text.contains("usage"), "{first_text}");

    gate.notify_one();
    let mut all = first_text;
    loop {
        match tokio::time::timeout(Duration::from_secs(3), stream.next())
            .await
            .expect("stream stalled")
        {
            Some(Ok(chunk)) => all.push_str(&String::from_utf8_lossy(&chunk)),
            Some(Err(e)) => panic!("chunk error: {e}"),
            None => break,
        }
    }
    assert!(all.contains("[DONE]"));

    // Request body leaving localhost is redacted.
    let sent = captured.lock().unwrap().clone().unwrap_or_default();
    assert!(
        !sent.contains(FAKE_STRIPE),
        "raw Stripe key egressed: {sent}"
    );
    assert!(!sent.contains(FAKE_AWS), "raw AWS key egressed: {sent}");
    assert!(sent.contains("[REDACTED:STRIPE_KEY:"), "{sent}");
    assert!(sent.contains("[REDACTED:AWS_KEY:"), "{sent}");

    // Ledger accounting.
    let event = wait_for_event(&state, "llm_call", None).await;
    assert_eq!(event.provider.as_deref(), Some("openai"));
    assert_eq!(event.model.as_deref(), Some("gpt-4o"));
    assert_eq!(event.decision, "redact");
    assert!(
        event.redacted_count >= 2,
        "redacted_count={}",
        event.redacted_count
    );
    assert_eq!(event.tokens_in, 1000);
    assert_eq!(event.tokens_out, 500);
    assert!(
        (event.cost_usd - 0.0075).abs() < 1e-9,
        "cost={}",
        event.cost_usd
    );
    let payload: Value = serde_json::from_str(&event.payload_json).unwrap();
    assert_eq!(payload["stream"], true);
    assert_eq!(payload["usage_source"], "provider");
    assert_eq!(payload["request_redactions"], 2);
    assert!(payload["text_preview"].as_str().unwrap().contains("Hello"));

    let session = state.ledger.get_session(&session_id).unwrap().unwrap();
    assert_eq!(session.total_tokens_in, 1000);
    assert_eq!(session.total_tokens_out, 500);
    assert!((session.total_cost_usd - 0.0075).abs() < 1e-9);

    let chain = state.ledger.verify_chain(&session_id).unwrap();
    assert!(chain.valid, "{:?}", chain.error);
    assert_eq!(chain.events, 1);

    // Tampering with a ledger row must break the chain.
    {
        let conn = rusqlite::Connection::open(dir.path().join("ledger.db")).unwrap();
        conn.execute(
            "UPDATE events SET payload_json = ?1 WHERE seq = ?2",
            rusqlite::params!["{\"tampered\":true}", event.seq],
        )
        .unwrap();
    }
    let chain = state.ledger.verify_chain(&session_id).unwrap();
    assert!(!chain.valid);
    assert!(chain.error.unwrap().contains("hash mismatch"));
}

// ---------------------------------------------------------------------------
// 2. Budget circuit breaker (HTTP 402 BLACKBOX_BUDGET_EXCEEDED)
// ---------------------------------------------------------------------------

async fn auto_sse_handler() -> Response {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    tokio::spawn(async move {
        let _ = tx
            .send(Ok(Bytes::from(
                "data: {\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
            )))
            .await;
        let _ = tx
            .send(Ok(Bytes::from(
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500}}\n\n",
            )))
            .await;
        let _ = tx.send(Ok(Bytes::from("data: [DONE]\n\n"))).await;
    });
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap()
}

#[tokio::test]
async fn budget_cap_returns_402_with_structured_error() {
    let dir = tempfile::tempdir().unwrap();
    let upstream =
        start_mock(Router::new().route("/v1/chat/completions", post(auto_sse_handler))).await;

    // First call costs $0.0075, which exceeds the tiny $0.004 budget afterwards.
    let mut opts = balanced_options(dir.path(), upstream);
    opts.budget_override = Some(0.004);
    let state = ProxyState::new(opts).unwrap();
    let proxy = start_proxy(state.clone()).await;
    let http = client();
    let body =
        json!({"model": "gpt-4o", "stream": true, "messages": [{"role": "user", "content": "hi"}]})
            .to_string();

    let first = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = first.text().await.unwrap();

    let event = wait_for_event(&state, "llm_call", None).await;
    assert!((event.cost_usd - 0.0075).abs() < 1e-9);
    assert!(state.spent_usd() > 0.004);

    let second = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 402);
    let payload: Value = read_json(second).await;
    assert_eq!(payload["error"]["code"], "BLACKBOX_BUDGET_EXCEEDED");
    assert_eq!(payload["error"]["type"], "blackbox_policy_error");
    assert!(payload["error"]["message"]
        .as_str()
        .unwrap()
        .contains("budget"));
    assert!((payload["error"]["spent_usd"].as_f64().unwrap() - 0.0075).abs() < 1e-9);
    assert!((payload["error"]["max_session_usd"].as_f64().unwrap() - 0.004).abs() < 1e-9);

    let blocked = wait_for_event(&state, "llm_blocked", Some("block")).await;
    let blocked_payload: Value = serde_json::from_str(&blocked.payload_json).unwrap();
    assert_eq!(blocked_payload["code"], "BLACKBOX_BUDGET_EXCEEDED");
    let chain = state.ledger.verify_chain(&state.session_id).unwrap();
    assert!(chain.valid, "{:?}", chain.error);
}

// ---------------------------------------------------------------------------
// 3. Consecutive upstream errors trip the breaker (HTTP 429)
// ---------------------------------------------------------------------------

async fn always_500() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, "upstream exploded").into_response()
}

#[tokio::test]
async fn consecutive_upstream_errors_trip_loop_breaker() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_mock(Router::new().route("/v1/chat/completions", post(always_500))).await;

    let mut config = PolicyConfig::preset("balanced").unwrap();
    config.loop_breaker.max_consecutive_errors = 3;
    config.loop_breaker.max_identical_tool_calls = 3;
    config.loop_breaker.window_secs = 60;
    config.budget.max_session_usd = 100.0;
    let mut overrides = HashMap::new();
    overrides.insert("openai".to_string(), upstream);
    let state = ProxyState::new(RuntimeOptions {
        home: Some(dir.path().to_path_buf()),
        workspace_root: dir.path().to_path_buf(),
        harness: "test".to_string(),
        policy_config: Some(config),
        upstream_overrides: overrides,
        ..RuntimeOptions::default()
    })
    .unwrap();
    let proxy = start_proxy(state.clone()).await;
    let http = client();
    let body =
        json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}).to_string();

    for i in 0..3 {
        let resp = http
            .post(format!("{proxy}/v1/openai/v1/chat/completions"))
            .header("content-type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 500, "request {i}");
        assert_eq!(resp.text().await.unwrap(), "upstream exploded");
    }

    let fourth = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(fourth.status(), 429);
    let payload: Value = read_json(fourth).await;
    assert_eq!(payload["error"]["code"], "BLACKBOX_LOOP_DETECTED");

    let events = state.ledger.list_events(&state.session_id, None).unwrap();
    let errors = events
        .iter()
        .filter(|e| e.kind == "llm_call" && e.decision == "error")
        .count();
    let blocked = events.iter().filter(|e| e.kind == "llm_blocked").count();
    assert_eq!(errors, 3, "events: {events:?}");
    assert_eq!(blocked, 1);
    assert!(state.ledger.verify_chain(&state.session_id).unwrap().valid);
}

// ---------------------------------------------------------------------------
// 4. Non-streaming JSON response: usage extraction + response DLP
// ---------------------------------------------------------------------------

async fn json_with_secret() -> Response {
    Json(json!({
        "id": "chatcmpl-json",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": format!("leaked token {FAKE_GITHUB} done")},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 200, "completion_tokens": 100}
    }))
    .into_response()
}

#[tokio::test]
async fn non_streaming_json_usage_and_response_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let upstream =
        start_mock(Router::new().route("/v1/chat/completions", post(json_with_secret))).await;
    let state = ProxyState::new(balanced_options(dir.path(), upstream)).unwrap();
    let proxy = start_proxy(state.clone()).await;
    let http = client();

    let resp = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(
            json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}).to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert!(
        !text.contains(FAKE_GITHUB),
        "raw secret leaked to client: {text}"
    );
    assert!(text.contains("[REDACTED:GITHUB_TOKEN:"), "{text}");
    let parsed: Value = serde_json::from_str(&text).unwrap();
    assert!(parsed["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .contains("[REDACTED:GITHUB_TOKEN:"));

    let event = wait_for_event(&state, "llm_call", None).await;
    assert_eq!(event.decision, "redact");
    assert!(event.redacted_count >= 1);
    assert_eq!(event.tokens_in, 200);
    assert_eq!(event.tokens_out, 100);
    let expected = 200.0 / 1_000_000.0 * 2.5 + 100.0 / 1_000_000.0 * 10.0;
    assert!(
        (event.cost_usd - expected).abs() < 1e-12,
        "cost={}",
        event.cost_usd
    );
    let payload: Value = serde_json::from_str(&event.payload_json).unwrap();
    assert_eq!(payload["stream"], false);
    assert_eq!(payload["response_redactions"], 1);
    assert_eq!(payload["usage_source"], "provider");
}

// ---------------------------------------------------------------------------
// 5. Halted session → 423; 6. Unknown provider → 404; health
// ---------------------------------------------------------------------------

#[tokio::test]
async fn halted_session_and_unknown_provider_and_health() {
    let dir = tempfile::tempdir().unwrap();
    let upstream =
        start_mock(Router::new().route("/v1/chat/completions", post(auto_sse_handler))).await;
    let state = ProxyState::new(balanced_options(dir.path(), upstream)).unwrap();
    let proxy = start_proxy(state.clone()).await;
    let http = client();

    let health = http.get(format!("{proxy}/health")).send().await.unwrap();
    assert_eq!(health.status(), 200);
    let health_json: Value = read_json(health).await;
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["service"], "blackbox");
    assert_eq!(health_json["proxy"], true);

    let unknown = http
        .post(format!("{proxy}/v1/mystery/v1/chat/completions"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 404);
    let payload: Value = read_json(unknown).await;
    assert_eq!(payload["error"]["code"], "BLACKBOX_UNKNOWN_PROVIDER");

    state
        .ledger
        .set_session_status(&state.session_id, "halted")
        .unwrap();
    let halted = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body("{\"model\":\"gpt-4o\"}")
        .send()
        .await
        .unwrap();
    assert_eq!(halted.status(), 423);
    let payload: Value = read_json(halted).await;
    assert_eq!(payload["error"]["code"], "BLACKBOX_SESSION_HALTED");

    let blocked = wait_for_event(&state, "llm_blocked", Some("block")).await;
    let blocked_payload: Value = serde_json::from_str(&blocked.payload_json).unwrap();
    assert_eq!(blocked_payload["code"], "BLACKBOX_SESSION_HALTED");
}

// ---------------------------------------------------------------------------
// 7. Tool-call deltas are surfaced in the ledger payload
// ---------------------------------------------------------------------------

async fn tool_call_sse_handler() -> Response {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    tokio::spawn(async move {
        let _ = tx
            .send(Ok(Bytes::from(
                "data: {\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"fs.write\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}]}}]}\n\n",
            )))
            .await;
        let _ = tx
            .send(Ok(Bytes::from(
                "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\n",
            )))
            .await;
        let _ = tx.send(Ok(Bytes::from("data: [DONE]\n\n"))).await;
    });
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap()
}

#[tokio::test]
async fn tool_call_deltas_are_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let upstream =
        start_mock(Router::new().route("/v1/chat/completions", post(tool_call_sse_handler))).await;
    let state = ProxyState::new(balanced_options(dir.path(), upstream)).unwrap();
    let proxy = start_proxy(state.clone()).await;
    let http = client();
    let resp = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(
            json!({"model": "gpt-4o", "stream": true, "messages": [{"role": "user", "content": "write a file"}]})
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await.unwrap();

    let event = wait_for_event(&state, "llm_call", None).await;
    let payload: Value = serde_json::from_str(&event.payload_json).unwrap();
    assert_eq!(payload["tool_calls"], json!(["fs.write"]));
    assert_eq!(payload["finish_reason"], "tool_calls");
    assert_eq!(event.tokens_in, 10);
    assert_eq!(event.tokens_out, 20);
    let _ = PolicyAction::Allow; // keep the shared type import used
}

// ---------------------------------------------------------------------------
// 8. Streaming response DLP must protect the ledger too
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SecretStreamMock;

async fn secret_sse_handler(State(_mock): State<SecretStreamMock>) -> Response {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    tokio::spawn(async move {
        // Split the secret across two TCP chunks to prove event-boundary
        // redaction, then a usage chunk.
        let part1 = "data: {\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"leaked sk_live_DE";
        let part2 =
            "MO_DO_NOT_USE_998877 and AKIAIOSFODNN7EXAMPLE\"},\"finish_reason\":null}]}\n\n";
        let _ = tx.send(Ok(Bytes::from(part1))).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = tx.send(Ok(Bytes::from(part2))).await;
        let _ = tx
            .send(Ok(Bytes::from(
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
            )))
            .await;
        let _ = tx.send(Ok(Bytes::from("data: [DONE]\n\n"))).await;
    });
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap()
}

#[tokio::test]
async fn streamed_upstream_secrets_are_redacted_before_ledger_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_mock(
        Router::new()
            .route("/v1/chat/completions", post(secret_sse_handler))
            .with_state(SecretStreamMock),
    )
    .await;
    let state = ProxyState::new(balanced_options(dir.path(), upstream)).unwrap();
    let session_id = state.session_id.clone();
    let proxy = start_proxy(state.clone()).await;
    let http = client();

    let body = json!({
        "model": "gpt-4o",
        "stream": true,
        "messages": [{"role": "user", "content": "hello"}]
    })
    .to_string();
    let resp = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut stream = resp.bytes_stream();
    let mut all = String::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(3), stream.next()).await {
            Ok(Some(Ok(chunk))) => all.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Some(Err(e))) => panic!("chunk error: {e}"),
            Ok(None) => break,
            Err(_) => panic!("stream stalled"),
        }
    }
    assert!(!all.contains(FAKE_STRIPE), "raw secret leaked to client");
    assert!(all.contains("[REDACTED:STRIPE_KEY:"), "{all}");

    let event = wait_for_event(&state, "llm_call", None).await;
    assert!(
        event.redacted_count >= 2,
        "redacted_count={}",
        event.redacted_count
    );
    assert!(
        !event.payload_json.contains(FAKE_STRIPE),
        "raw Stripe key persisted in ledger payload: {}",
        event.payload_json
    );
    assert!(
        !event.payload_json.contains(FAKE_AWS),
        "raw AWS key persisted in ledger payload: {}",
        event.payload_json
    );
    assert!(
        event.payload_json.contains("[REDACTED:STRIPE_KEY:"),
        "{}",
        event.payload_json
    );
    assert!(state.ledger.verify_chain(&session_id).unwrap().valid);
}

#[tokio::test]
async fn single_call_cap_blocks_before_upstream_spend() {
    let dir = tempfile::tempdir().unwrap();
    let upstream =
        start_mock(Router::new().route("/v1/chat/completions", post(auto_sse_handler))).await;
    let mut config = PolicyConfig::preset("balanced").unwrap();
    config.budget.max_single_call_usd = 0.0001;
    let mut options = balanced_options(dir.path(), upstream);
    options.policy_config = Some(config);
    let state = ProxyState::new(options).unwrap();
    let proxy = start_proxy(state.clone()).await;
    let http = client();

    let body = json!({
        "model": "gpt-4o",
        "max_tokens": 100_000,
        "messages": [{"role": "user", "content": "hi"}]
    })
    .to_string();
    let resp = http
        .post(format!("{proxy}/v1/openai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 402);
    let payload = read_json(resp).await;
    assert_eq!(payload["error"]["code"], "BLACKBOX_SINGLE_CALL_CAP");
    assert_eq!(payload["error"]["max_single_call_usd"], 0.0001);

    let event = wait_for_event(&state, "llm_blocked", Some("block")).await;
    assert!(event.payload_json.contains("BLACKBOX_SINGLE_CALL_CAP"));
    assert!(state.ledger.verify_chain(&state.session_id).unwrap().valid);
}
