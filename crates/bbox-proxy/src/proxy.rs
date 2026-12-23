// SPDX-License-Identifier: Apache-2.0
//! Local reverse proxy for LLM provider traffic.
//!
//! Route prefixes: `/v1/{provider}/*` where provider is one of `openai`,
//! `anthropic`, `gemini`, `xai`, `openrouter` or `bedrock`. Streaming SSE
//! responses are forwarded event-by-event while a tee'd parser extracts token
//! usage and tool calls, and DLP redaction runs before egress and on responses.

use std::time::Instant;

use axum::body::Body;
use axum::extract::{OriginalUri, State};
use axum::http::{header, HeaderMap, HeaderName, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use bbox_core::{EventRecord, NewEvent, VERSION};
use bbox_policy::Redaction;
use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::redact_stream::StreamRedactor;
use crate::sse::UsageParser;
use crate::state::ProxyState;

/// Maximum accepted request body size (32 MiB).
pub const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
/// Maximum buffered upstream response size for non-streaming responses (16 MiB).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Build the proxy router (health + provider routes) with state applied.
pub fn proxy_router(state: ProxyState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/{provider}", any(proxy_handler))
        .route("/v1/{provider}/{*rest}", any(proxy_handler))
        .with_state(state)
}

async fn health_handler(State(state): State<ProxyState>) -> Response {
    Json(json!({
        "status": "ok",
        "service": "blackbox",
        "version": VERSION,
        "session_id": state.session_id,
        "proxy": true
    }))
    .into_response()
}

fn is_skipped_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "host"
    )
}

fn error_response(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    extra: Option<Value>,
) -> Response {
    let mut obj = serde_json::Map::new();
    obj.insert("code".to_string(), json!(code));
    obj.insert("message".to_string(), json!(message.into()));
    obj.insert("type".to_string(), json!("blackbox_policy_error"));
    if let Some(Value::Object(extra)) = extra {
        for (key, value) in extra {
            obj.insert(key, value);
        }
    }
    (status, Json(json!({ "error": Value::Object(obj) }))).into_response()
}

fn append_and_publish(state: &ProxyState, ev: NewEvent) -> Option<EventRecord> {
    match state.ledger.append_event(ev) {
        Ok(record) => {
            if let Ok(data) = serde_json::to_value(&record) {
                state.publish("event", data);
            }
            Some(record)
        }
        Err(e) => {
            eprintln!("[blackbox] failed to append ledger event: {e}");
            None
        }
    }
}

fn extract_model(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    value
        .get("model")
        .and_then(Value::as_str)
        .map(|s| s.to_string())
}

/// Conservative pre-flight estimate for `max_single_call_usd` enforcement.
///
/// Input tokens are estimated from the raw request size; the output side uses
/// the caller's declared `max_tokens`/`max_completion_tokens` ceiling when
/// present (otherwise the input estimate), so a call that could exceed the cap
/// is rejected before any upstream spend. Returns the estimated USD cost.
fn estimate_single_call_usd(state: &ProxyState, provider: &str, body: &[u8], model: &str) -> f64 {
    let value: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return 0.0,
    };
    let input_tokens = crate::sse::estimate_tokens(body.len());
    let declared_output = value
        .get("max_completion_tokens")
        .or_else(|| value.get("max_tokens"))
        .or_else(|| value.get("max_output_tokens"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let output_tokens = if declared_output > 0 {
        declared_output
    } else {
        input_tokens
    };
    let cost = state
        .policy
        .pricing()
        .estimate(provider, model, input_tokens, output_tokens);
    if cost.matched_pricing {
        cost.total_usd
    } else {
        0.0
    }
}

async fn read_limited(resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(item) = stream.next().await {
        let chunk = item.map_err(|e| e.to_string())?;
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(format!("upstream response exceeded {limit} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn redact_optional_utf8(state: &ProxyState, raw: &[u8]) -> (Vec<u8>, Vec<Redaction>) {
    match std::str::from_utf8(raw) {
        Ok(text) => {
            let (redacted, reds) = state.policy.redact_text(text);
            if reds.is_empty() {
                (raw.to_vec(), reds)
            } else {
                (redacted.into_bytes(), reds)
            }
        }
        Err(_) => (raw.to_vec(), Vec::new()),
    }
}

fn build_upstream_response(status: StatusCode, headers: &HeaderMap, body: Body) -> Response {
    let mut builder = Response::builder().status(status);
    if let Some(out_headers) = builder.headers_mut() {
        for (name, value) in headers.iter() {
            if is_skipped_header(name)
                || name == header::CONTENT_ENCODING
                || name == header::CONTENT_LENGTH
            {
                continue;
            }
            out_headers.append(name.clone(), value.clone());
        }
    }
    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn proxy_handler(
    State(state): State<ProxyState>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let path = uri.path().to_string();
    let after = path.strip_prefix("/v1/").unwrap_or("");
    let mut parts = after.splitn(2, '/');
    let provider_raw = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    let provider = provider_raw.to_ascii_lowercase();

    let Some(base) = state.upstreams.resolve(&provider).map(|s| s.to_string()) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "BLACKBOX_UNKNOWN_PROVIDER",
            format!(
                "Unknown provider `{provider_raw}`. Supported providers: openai, anthropic, gemini, xai, openrouter, bedrock."
            ),
            None,
        );
    };

    if state
        .ledger
        .session_halted(&state.session_id)
        .unwrap_or(false)
    {
        append_and_publish(
            &state,
            NewEvent::new(&state.session_id, "llm_blocked")
                .provider(provider.clone())
                .decision("block")
                .payload(json!({
                    "code": "BLACKBOX_SESSION_HALTED",
                    "provider": provider,
                    "path": path
                })),
        );
        return error_response(
            StatusCode::LOCKED,
            "BLACKBOX_SESSION_HALTED",
            "Session was halted by an operator (Deny & Halt). Start a new session to continue.",
            None,
        );
    }

    let body_bytes = match axum::body::to_bytes(body, MAX_REQUEST_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "BLACKBOX_BODY_TOO_LARGE",
                format!("Request body exceeds the {MAX_REQUEST_BYTES} byte limit."),
                None,
            );
        }
    };
    let model_req = extract_model(&body_bytes);

    // Hard session spend cap.
    let budget = state.budget_status();
    if !budget.allowed {
        let message = format!(
            "Session budget exceeded: spent ${:.4} of ${:.4}. Increase --budget or start a new session.",
            budget.spent_usd, budget.max_session_usd
        );
        append_and_publish(
            &state,
            NewEvent::new(&state.session_id, "llm_blocked")
                .provider(provider.clone())
                .model(model_req.clone().unwrap_or_else(|| "unknown".to_string()))
                .decision("block")
                .payload(json!({
                    "code": "BLACKBOX_BUDGET_EXCEEDED",
                    "provider": provider,
                    "path": path,
                    "spent_usd": budget.spent_usd,
                    "max_session_usd": budget.max_session_usd,
                    "remaining_usd": budget.remaining_usd
                })),
        );
        return error_response(
            StatusCode::PAYMENT_REQUIRED,
            "BLACKBOX_BUDGET_EXCEEDED",
            message,
            Some(json!({
                "spent_usd": budget.spent_usd,
                "max_session_usd": budget.max_session_usd,
                "remaining_usd": budget.remaining_usd
            })),
        );
    }

    // Hard per-call spend cap (before any upstream spend).
    if let Some(model) = model_req.as_deref() {
        let estimated = estimate_single_call_usd(&state, &provider, &body_bytes, model);
        if !state.policy.check_single_call(estimated) {
            let max = state.policy.config().budget.max_single_call_usd;
            append_and_publish(
                &state,
                NewEvent::new(&state.session_id, "llm_blocked")
                    .provider(provider.clone())
                    .model(model.to_string())
                    .decision("block")
                    .payload(json!({
                        "code": "BLACKBOX_SINGLE_CALL_CAP",
                        "provider": provider,
                        "path": path,
                        "estimated_usd": estimated,
                        "max_single_call_usd": max
                    })),
            );
            return error_response(
                StatusCode::PAYMENT_REQUIRED,
                "BLACKBOX_SINGLE_CALL_CAP",
                format!(
                    "Estimated single-call cost ${estimated:.4} exceeds max_single_call_usd ${max:.4}."
                ),
                Some(json!({
                    "estimated_usd": estimated,
                    "max_single_call_usd": max
                })),
            );
        }
    }

    // Circuit breaker (consecutive upstream failures).
    if state.policy.is_loop_tripped() {
        append_and_publish(
            &state,
            NewEvent::new(&state.session_id, "llm_blocked")
                .provider(provider.clone())
                .model(model_req.clone().unwrap_or_else(|| "unknown".to_string()))
                .decision("block")
                .payload(json!({
                    "code": "BLACKBOX_LOOP_DETECTED",
                    "provider": provider,
                    "path": path
                })),
        );
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "BLACKBOX_LOOP_DETECTED",
            "Circuit breaker open after repeated upstream failures.",
            None,
        );
    }

    // DLP: redact secrets in the request body before egress.
    let request_text_opt = std::str::from_utf8(&body_bytes).ok().map(|s| s.to_string());
    let (forward_body, request_redactions): (Vec<u8>, Vec<Redaction>) = match &request_text_opt {
        Some(text) => {
            let (redacted, reds) = state.policy.redact_text(text);
            if reds.is_empty() {
                (body_bytes.to_vec(), reds)
            } else {
                (redacted.into_bytes(), reds)
            }
        }
        None => (body_bytes.to_vec(), Vec::new()),
    };
    let request_text_for_estimate = request_text_opt.unwrap_or_default();
    let request_redaction_count = request_redactions.len();

    // Build upstream URL.
    let mut url = format!(
        "{}/{}",
        base.trim_end_matches('/'),
        rest.trim_start_matches('/')
    );
    if let Some(query) = uri.query() {
        url.push('?');
        url.push_str(query);
    }

    let req_method =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::POST);
    let mut rb = state.http.request(req_method, &url);
    for (name, value) in headers.iter() {
        if is_skipped_header(name) || name.as_str().eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        rb = rb.header(name.clone(), value.clone());
    }
    rb = rb.header(reqwest::header::ACCEPT_ENCODING, "identity");

    let upstream_resp = match rb.body(forward_body).send().await {
        Ok(resp) => resp,
        Err(e) => {
            let err_text = e.to_string();
            state.policy.record_llm_outcome(true);
            append_and_publish(
                &state,
                NewEvent::new(&state.session_id, "llm_call")
                    .provider(provider.clone())
                    .model(model_req.clone().unwrap_or_else(|| "unknown".to_string()))
                    .decision("error")
                    .payload(json!({
                        "provider": provider,
                        "method": method.as_str(),
                        "path": path,
                        "stream": false,
                        "error": err_text,
                        "request_redactions": request_redaction_count
                    })),
            );
            return error_response(
                StatusCode::BAD_GATEWAY,
                "BLACKBOX_UPSTREAM_ERROR",
                format!("Upstream request failed: {err_text}"),
                None,
            );
        }
    };

    let upstream_status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_success = upstream_resp.status().is_success();
    let response_headers = upstream_resp.headers().clone();
    let started = Instant::now();

    // Upstream error status: buffer, redact, log and relay with the same status.
    if !is_success {
        state.policy.record_llm_outcome(true);
        let raw = match read_limited(upstream_resp, MAX_RESPONSE_BYTES).await {
            Ok(raw) => raw,
            Err(err) => {
                append_and_publish(
                    &state,
                    NewEvent::new(&state.session_id, "llm_call")
                        .provider(provider.clone())
                        .model(model_req.clone().unwrap_or_else(|| "unknown".to_string()))
                        .decision("error")
                        .payload(json!({
                            "provider": provider,
                            "method": method.as_str(),
                            "path": path,
                            "status": upstream_status.as_u16(),
                            "stream": false,
                            "error": err
                        })),
                );
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "BLACKBOX_UPSTREAM_ERROR",
                    format!("Failed to read upstream error response: {err}"),
                    None,
                );
            }
        };
        let (out_bytes, resp_reds) = redact_optional_utf8(&state, &raw);
        let mut parser = UsageParser::new(&provider);
        if let Ok(value) = serde_json::from_slice::<Value>(&out_bytes) {
            parser.feed_json(&value);
        }
        parser.finish();
        let (parsed_in, parsed_out, usage_source) = parser.finalize(&request_text_for_estimate);
        let has_usage = parser.usage().0.is_some() || parser.usage().1.is_some();
        let (tin, tout) = if has_usage {
            (parsed_in, parsed_out)
        } else {
            (0, 0)
        };
        let model = model_req
            .clone()
            .or_else(|| parser.model())
            .unwrap_or_else(|| "unknown".to_string());
        let cost = state
            .policy
            .pricing()
            .estimate(&provider, &model, tin, tout);
        let total_reds = request_redaction_count + resp_reds.len();
        append_and_publish(
            &state,
            NewEvent::new(&state.session_id, "llm_call")
                .provider(provider.clone())
                .model(model.clone())
                .decision("error")
                .redacted_count(total_reds as i64)
                .usage(
                    tin,
                    tout,
                    if tin > 0 || tout > 0 {
                        cost.total_usd
                    } else {
                        0.0
                    },
                )
                .payload(json!({
                    "provider": provider,
                    "method": method.as_str(),
                    "path": path,
                    "status": upstream_status.as_u16(),
                    "stream": false,
                    "model": model,
                    "error": "upstream returned non-2xx status",
                    "usage_source": usage_source.as_str(),
                    "request_redactions": request_redaction_count,
                    "response_redactions": resp_reds.len(),
                    "duration_ms": started.elapsed().as_millis() as u64
                })),
        );
        return build_upstream_response(upstream_status, &response_headers, Body::from(out_bytes));
    }

    // Streaming SSE pass-through.
    if content_type.contains("text/event-stream") {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
        let task_state = state.clone();
        let provider_c = provider.clone();
        let model_req_c = model_req.clone();
        let path_c = path.clone();
        let method_c = method.as_str().to_string();
        let request_text_c = request_text_for_estimate.clone();
        let req_reds_count = request_redaction_count;
        let status_code = upstream_status.as_u16();

        tokio::spawn(async move {
            let mut parser = UsageParser::new(&provider_c);
            let mut redactor = StreamRedactor::new();
            let mut response_redactions: Vec<Redaction> = Vec::new();
            let mut client_open = true;
            let mut read_error: Option<String> = None;
            let mut stream = upstream_resp.bytes_stream();

            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => {
                        let (out, reds) =
                            redactor.push(&chunk, |s| task_state.policy.redact_text(s));
                        response_redactions.extend(reds);
                        if !out.is_empty() {
                            // Parse only the redacted bytes so raw secrets can
                            // never reach the ledger preview/tool-call fields.
                            parser.feed(&out);
                            if client_open && tx.send(Ok(Bytes::from(out))).await.is_err() {
                                client_open = false;
                            }
                        }
                    }
                    Err(e) => {
                        read_error = Some(e.to_string());
                        break;
                    }
                }
            }
            parser.finish();
            let (tail, reds) = redactor.finish(|s| task_state.policy.redact_text(s));
            response_redactions.extend(reds);
            if !tail.is_empty() {
                parser.feed(&tail);
                if client_open {
                    let _ = tx.send(Ok(Bytes::from(tail))).await;
                }
            }

            let total_reds = req_reds_count + response_redactions.len();
            let duration_ms = started.elapsed().as_millis() as u64;

            if let Some(err) = read_error {
                if client_open {
                    let _ = tx.send(Err(std::io::Error::other(err.clone()))).await;
                }
                drop(tx);
                let model = model_req_c.clone().unwrap_or_else(|| "unknown".to_string());
                append_and_publish(
                    &task_state,
                    NewEvent::new(&task_state.session_id, "llm_call")
                        .provider(provider_c.clone())
                        .model(model.clone())
                        .decision("error")
                        .redacted_count(total_reds as i64)
                        .payload(json!({
                            "provider": provider_c.clone(),
                            "method": method_c.clone(),
                            "path": path_c.clone(),
                            "status": status_code,
                            "stream": true,
                            "model": model,
                            "error": err,
                            "request_redactions": req_reds_count,
                            "response_redactions": response_redactions.len(),
                            "duration_ms": duration_ms
                        })),
                );
                task_state.policy.record_llm_outcome(true);
                return;
            }
            drop(tx);

            let (tin, tout, usage_source) = parser.finalize(&request_text_c);
            let model = model_req_c
                .clone()
                .or_else(|| parser.model())
                .unwrap_or_else(|| "unknown".to_string());
            let cost = task_state
                .policy
                .pricing()
                .estimate(&provider_c, &model, tin, tout);
            let payload = json!({
                "provider": provider_c.clone(),
                "method": method_c.clone(),
                "path": path_c.clone(),
                "status": status_code,
                "stream": true,
                "model": model,
                "usage_source": usage_source.as_str(),
                "pricing_matched": cost.matched_pricing,
                "request_redactions": req_reds_count,
                "response_redactions": response_redactions.len(),
                "text_preview": parser.preview(400),
                "tool_calls": parser.tool_calls(),
                "finish_reason": parser.finish_reason(),
                "duration_ms": duration_ms
            });
            let decision = if total_reds > 0 { "redact" } else { "allow" };
            append_and_publish(
                &task_state,
                NewEvent::new(&task_state.session_id, "llm_call")
                    .provider(provider_c.clone())
                    .model(model)
                    .decision(decision)
                    .redacted_count(total_reds as i64)
                    .usage(tin, tout, cost.total_usd)
                    .payload(payload),
            );
            task_state.policy.record_llm_outcome(false);
        });

        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        return build_upstream_response(
            upstream_status,
            &response_headers,
            Body::from_stream(stream),
        );
    }

    // Non-streaming JSON / other response.
    let raw = match read_limited(upstream_resp, MAX_RESPONSE_BYTES).await {
        Ok(raw) => raw,
        Err(err) => {
            state.policy.record_llm_outcome(true);
            append_and_publish(
                &state,
                NewEvent::new(&state.session_id, "llm_call")
                    .provider(provider.clone())
                    .model(model_req.clone().unwrap_or_else(|| "unknown".to_string()))
                    .decision("error")
                    .payload(json!({
                        "provider": provider,
                        "method": method.as_str(),
                        "path": path,
                        "status": upstream_status.as_u16(),
                        "stream": false,
                        "error": err
                    })),
            );
            return error_response(
                StatusCode::BAD_GATEWAY,
                "BLACKBOX_UPSTREAM_ERROR",
                format!("Failed to read upstream response: {err}"),
                None,
            );
        }
    };
    let (out_bytes, resp_reds) = redact_optional_utf8(&state, &raw);
    let mut parser = UsageParser::new(&provider);
    if let Ok(value) = serde_json::from_slice::<Value>(&out_bytes) {
        parser.feed_json(&value);
    }
    parser.finish();
    let (tin, tout, usage_source) = parser.finalize(&request_text_for_estimate);
    let model = model_req
        .clone()
        .or_else(|| parser.model())
        .unwrap_or_else(|| "unknown".to_string());
    let cost = state
        .policy
        .pricing()
        .estimate(&provider, &model, tin, tout);
    let total_reds = request_redaction_count + resp_reds.len();
    let payload = json!({
        "provider": provider,
        "method": method.as_str(),
        "path": path,
        "status": upstream_status.as_u16(),
        "stream": false,
        "model": model,
        "usage_source": usage_source.as_str(),
        "pricing_matched": cost.matched_pricing,
        "request_redactions": request_redaction_count,
        "response_redactions": resp_reds.len(),
        "text_preview": parser.preview(400),
        "tool_calls": parser.tool_calls(),
        "finish_reason": parser.finish_reason(),
        "duration_ms": started.elapsed().as_millis() as u64
    });
    let decision = if total_reds > 0 { "redact" } else { "allow" };
    append_and_publish(
        &state,
        NewEvent::new(&state.session_id, "llm_call")
            .provider(provider.clone())
            .model(model)
            .decision(decision)
            .redacted_count(total_reds as i64)
            .usage(tin, tout, cost.total_usd)
            .payload(payload),
    );
    state.policy.record_llm_outcome(false);
    build_upstream_response(upstream_status, &response_headers, Body::from(out_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_model_reads_json_field_only() {
        assert_eq!(
            extract_model(br#"{"model":"gpt-4o","messages":[]}"#),
            Some("gpt-4o".to_string())
        );
        assert_eq!(extract_model(br#"{"messages":[]}"#), None);
        assert_eq!(extract_model(b"not json"), None);
    }

    #[test]
    fn skipped_headers_cover_hop_by_hop() {
        for name in [
            "connection",
            "transfer-encoding",
            "content-length",
            "host",
            "upgrade",
        ] {
            assert!(is_skipped_header(&HeaderName::from_static(name)), "{name}");
        }
        assert!(!is_skipped_header(&HeaderName::from_static("content-type")));
    }
}
