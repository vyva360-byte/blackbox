// SPDX-License-Identifier: Apache-2.0
//! BLACKBOX embedded Local Web Inspector: assets compiled into the binary with
//! `rust-embed`, plus the local JSON / SSE API served on the same loopback
//! listener as the LLM proxy.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path as PathParam, Query, State};
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use bbox_core::{
    gen_id, Approval, CoreError, Session, MAX_APPROVAL_RESPONSE_BYTES, VERSION,
};
use bbox_policy::ApprovalDecision;
use bbox_proxy::{proxy_router, ProxyState};
use bbox_snapshot::{RewindReport, SessionDiff, SnapshotEngine, SnapshotError};
use futures_util::Stream;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

#[derive(RustEmbed)]
#[folder = "assets/"]
struct Assets;

/// Error returned by the local JSON API (`{"error":{"code","message"}}`).
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "error": {
                "code": self.code,
                "message": self.message,
            }
        });
        (self.status, Json(body)).into_response()
    }
}

impl From<CoreError> for ApiError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::NotFound(msg) => ApiError::not_found("NOT_FOUND", msg),
            CoreError::Conflict(msg) => ApiError::conflict("CONFLICT", msg),
            CoreError::Invalid(msg) => ApiError::bad_request("INVALID_REQUEST", msg),
            other => ApiError::internal(other.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// Static assets
// ---------------------------------------------------------------------------

fn content_type_for(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "json" => "application/json; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn asset_response(path: &str) -> Response {
    match Assets::get(path) {
        Some(content) => {
            let content_type = content_type_for(path);
            let cache = if path.ends_with(".html") {
                "no-store"
            } else {
                "public, max-age=3600"
            };
            let mut response = Response::new(Body::from(content.data.into_owned()));
            let headers = response.headers_mut();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
            headers.insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            response
        }
        None => {
            ApiError::not_found("NOT_FOUND", format!("asset `{path}` not found")).into_response()
        }
    }
}

async fn index_html() -> Response {
    asset_response("index.html")
}

async fn asset_handler(PathParam(path): PathParam<String>) -> Response {
    asset_response(path.trim_start_matches('/'))
}

async fn fallback(uri: Uri) -> ApiError {
    ApiError::not_found("NOT_FOUND", format!("No route for {}", uri.path()))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn resolve_session(state: &ProxyState, reference: &str) -> Result<Session, ApiError> {
    state
        .ledger
        .resolve_session(Some(reference))
        .map_err(|err| match err {
            CoreError::NotFound(msg) => ApiError::not_found("SESSION_NOT_FOUND", msg),
            other => ApiError::from(other),
        })
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(
    body: &Bytes,
    empty_default: Option<T>,
) -> Result<T, ApiError> {
    let raw: &[u8] = body.as_ref();
    let has_content = raw.iter().any(|b| !b.is_ascii_whitespace());
    if !has_content {
        if let Some(default) = empty_default {
            return Ok(default);
        }
        return Err(ApiError::bad_request(
            "INVALID_BODY",
            "A JSON request body is required.",
        ));
    }
    serde_json::from_slice::<T>(raw).map_err(|err| {
        ApiError::bad_request("INVALID_BODY", format!("Invalid JSON request body: {err}"))
    })
}

fn snapshot_preconditions(state: &ProxyState, session: &Session) -> Result<PathBuf, ApiError> {
    let snapshots = state
        .ledger
        .list_file_snapshots(&session.id)
        .map_err(ApiError::from)?;
    if snapshots.is_empty() {
        return Err(ApiError::conflict(
            "DIFF_UNAVAILABLE",
            format!(
                "No shadow-FS snapshot exists for session {} — start a session with `bbox wrap` to capture a baseline.",
                session.id
            ),
        ));
    }
    let workspace = PathBuf::from(&session.cwd);
    if !workspace.is_dir() {
        return Err(ApiError::conflict(
            "DIFF_UNAVAILABLE",
            format!(
                "Workspace directory {} no longer exists, so the diff cannot be computed.",
                workspace.display()
            ),
        ));
    }
    Ok(workspace)
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

async fn api_health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "blackbox-ui",
        "version": VERSION,
    }))
}

async fn api_status(State(state): State<ProxyState>) -> Result<Json<Value>, ApiError> {
    let stats = state
        .ledger
        .session_stats(&state.session_id)
        .map_err(ApiError::from)?;
    let budget = state.budget_status();
    let pending_current = state
        .ledger
        .list_approvals(Some(&state.session_id), Some("pending"))
        .map_err(ApiError::from)?
        .len();
    let pending_total = state
        .ledger
        .list_approvals(None, Some("pending"))
        .map_err(ApiError::from)?
        .len();
    let sessions_count = state
        .ledger
        .list_sessions(10_000)
        .map_err(ApiError::from)?
        .len();
    let profile = state
        .policy
        .config()
        .profile
        .clone()
        .unwrap_or_else(|| "custom".to_string());

    Ok(Json(json!({
        "name": "BLACKBOX",
        "version": VERSION,
        "session_id": state.session_id,
        "harness": state.harness,
        "workspace_root": state.workspace_root.to_string_lossy(),
        "policy_profile": profile,
        "policy_hash": state.policy.policy_hash(),
        "telemetry": false,
        "ledger_path": state.ledger.db_path().to_string_lossy(),
        "budget": budget,
        "counters": {
            "events": stats.events_count,
            "llm_calls": stats.llm_calls,
            "tool_calls": stats.tool_calls,
            "redacted_count": stats.redacted_count,
            "pending_approvals": pending_current,
            "pending_approvals_total": pending_total,
            "sessions": sessions_count,
        },
    })))
}

async fn api_list_sessions(State(state): State<ProxyState>) -> Result<Json<Value>, ApiError> {
    let sessions = state.ledger.list_sessions(100).map_err(ApiError::from)?;
    let mut out = Vec::with_capacity(sessions.len());
    for session in sessions {
        let stats = match state.ledger.session_stats(&session.id) {
            Ok(stats) => stats,
            Err(CoreError::NotFound(_)) => continue,
            Err(err) => return Err(ApiError::from(err)),
        };
        let pending = state
            .ledger
            .list_approvals(Some(&session.id), Some("pending"))
            .map_err(ApiError::from)?
            .len();
        out.push(json!({
            "session": stats.session,
            "events_count": stats.events_count,
            "llm_calls": stats.llm_calls,
            "tool_calls": stats.tool_calls,
            "redacted_count": stats.redacted_count,
            "chain_valid": stats.chain.valid,
            "pending_approvals": pending,
        }));
    }
    Ok(Json(json!({
        "active_session_id": state.session_id,
        "sessions": out,
    })))
}

async fn api_get_session(
    State(state): State<ProxyState>,
    PathParam(id): PathParam<String>,
) -> Result<Json<Value>, ApiError> {
    let session = resolve_session(&state, &id)?;
    let stats = state
        .ledger
        .session_stats(&session.id)
        .map_err(ApiError::from)?;
    let events = state
        .ledger
        .list_events(&session.id, None)
        .map_err(ApiError::from)?;
    let pending = state
        .ledger
        .list_approvals(Some(&session.id), Some("pending"))
        .map_err(ApiError::from)?;
    Ok(Json(json!({
        "session": stats.session,
        "events": events,
        "chain": stats.chain,
        "stats": {
            "events_count": stats.events_count,
            "llm_calls": stats.llm_calls,
            "tool_calls": stats.tool_calls,
            "redacted_count": stats.redacted_count,
        },
        "pending_approvals": pending,
    })))
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    last: Option<usize>,
}

async fn api_session_events(
    State(state): State<ProxyState>,
    PathParam(id): PathParam<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<Value>, ApiError> {
    let session = resolve_session(&state, &id)?;
    let events = state
        .ledger
        .list_events(&session.id, query.last)
        .map_err(ApiError::from)?;
    Ok(Json(json!({
        "session_id": session.id,
        "events": events,
    })))
}

#[derive(Debug, Deserialize)]
struct DiffQuery {
    step: Option<i64>,
}

async fn api_session_diff(
    State(state): State<ProxyState>,
    PathParam(id): PathParam<String>,
    Query(query): Query<DiffQuery>,
) -> Result<Json<SessionDiff>, ApiError> {
    let session = resolve_session(&state, &id)?;
    let workspace = snapshot_preconditions(&state, &session)?;
    let st = state.clone();
    let session_id = session.id.clone();
    let step = query.step;
    let joined = tokio::task::spawn_blocking(move || -> Result<SessionDiff, String> {
        let engine = SnapshotEngine::open(&st.home, &workspace, st.ledger.clone(), &session_id)
            .map_err(|e| e.to_string())?;
        engine.diff(step).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| ApiError::internal(format!("diff task failed: {e}")))?;
    match joined {
        Ok(diff) => Ok(Json(diff)),
        Err(message) => Err(ApiError::conflict("DIFF_UNAVAILABLE", message)),
    }
}

#[derive(Debug, Deserialize, Default)]
struct RewindBody {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    step: Option<i64>,
    #[serde(default)]
    plan_id: Option<String>,
}

#[derive(Serialize)]
struct RewindResponse {
    #[serde(flatten)]
    report: RewindReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in_ms: Option<u64>,
}

const REWIND_PLAN_TTL: Duration = Duration::from_secs(60);
const REWIND_PLAN_CAP: usize = 64;

struct RewindPlan {
    session_id: String,
    step: Option<i64>,
    fingerprint: String,
    expires_at: Instant,
}

#[derive(Default)]
struct RewindPlans {
    plans: BTreeMap<String, RewindPlan>,
}

type SharedRewindPlans = Arc<Mutex<RewindPlans>>;

impl RewindPlans {
    fn issue(
        &mut self,
        session_id: String,
        step: Option<i64>,
        fingerprint: String,
    ) -> Result<String, ApiError> {
        let now = Instant::now();
        self.plans.retain(|_, plan| plan.expires_at > now);
        if self.plans.len() >= REWIND_PLAN_CAP {
            return Err(ApiError::conflict(
                "REWIND_PLAN_LIMIT",
                "Too many rollback previews; wait for them to expire.",
            ));
        }
        // Local correlation id, not authentication. The local API trust
        // boundary remains unchanged; the fingerprint never leaves the server.
        let id = gen_id("rp");
        if self.plans.contains_key(&id) {
            return Err(ApiError::conflict(
                "REWIND_PLAN_LIMIT",
                "Could not issue a unique rollback preview; try again.",
            ));
        }
        self.plans.insert(
            id.clone(),
            RewindPlan {
                session_id,
                step,
                fingerprint,
                expires_at: now + REWIND_PLAN_TTL,
            },
        );
        Ok(id)
    }

    fn consume(
        &mut self,
        id: &str,
        session_id: &str,
        step: Option<i64>,
    ) -> Result<RewindPlan, ApiError> {
        let plan = self.plans.remove(id).filter(|plan| {
            plan.expires_at > Instant::now() && plan.session_id == session_id && plan.step == step
        });
        plan.ok_or_else(|| ApiError::conflict("REWIND_PLAN_STALE", "Rollback preview is expired, unknown, already used or for another session/step. Create a fresh preview."))
    }
}

fn rewind_error(err: SnapshotError, dry_run: bool) -> ApiError {
    match err {
        error @ SnapshotError::StalePlan => {
            ApiError::conflict("REWIND_PLAN_STALE", error.to_string())
        }
        error @ SnapshotError::RewindIdentityUnavailable => {
            ApiError::conflict("REWIND_IDENTITY_UNAVAILABLE", error.to_string())
        }
        error @ SnapshotError::RewindInterrupted(_) => {
            ApiError::conflict("REWIND_INTERRUPTED", error.to_string())
        }
        other => {
            let message = if dry_run {
                other.to_string()
            } else {
                format!("{other}. Inspect the original workspace before retrying; some actions may have completed.")
            };
            ApiError::conflict("REWIND_UNAVAILABLE", message)
        }
    }
}

async fn api_session_rewind(
    State(state): State<ProxyState>,
    Extension(plans): Extension<SharedRewindPlans>,
    PathParam(id): PathParam<String>,
    body: Bytes,
) -> Result<Json<RewindResponse>, ApiError> {
    let session = resolve_session(&state, &id)?;
    let request: RewindBody = parse_json_body(&body, Some(RewindBody::default()))?;
    let st = state.clone();
    let session_id = session.id.clone();
    let dry_run = request.dry_run;
    let step = request.step;
    // Consume before attempting the operation, including failure/uncertainty.
    // A confirmation without a plan is no longer an implicit real rewind.
    let plan = if dry_run {
        if request.plan_id.is_some() {
            return Err(ApiError::bad_request(
                "INVALID_BODY",
                "A rollback preview does not take a plan_id.",
            ));
        }
        None
    } else {
        let id = request.plan_id.as_deref().ok_or_else(|| {
            ApiError::conflict(
                "REWIND_PLAN_REQUIRED",
                "Create a rollback preview with dry_run:true, then confirm with its plan_id.",
            )
        })?;
        let mut store = plans
            .lock()
            .map_err(|_| ApiError::internal("Rollback preview store unavailable"))?;
        Some(store.consume(id, &session_id, step)?)
    };
    let workspace = snapshot_preconditions(&state, &session)?;
    let joined = tokio::task::spawn_blocking(
        move || -> Result<(RewindReport, Option<String>), SnapshotError> {
            let engine =
                SnapshotEngine::open(&st.home, &workspace, st.ledger.clone(), &session_id)?;
            match plan {
                Some(plan) => engine
                    .confirm_rewind(step, &plan.fingerprint, plan.expires_at)
                    .map(|report| (report, None)),
                None => engine
                    .preview_rewind(step)
                    .map(|(report, fingerprint)| (report, Some(fingerprint))),
            }
        },
    )
    .await
    .map_err(|e| ApiError::internal(format!("rewind task failed: {e}")))?;
    let (report, fingerprint) = joined.map_err(|err| rewind_error(err, dry_run))?;
    let plan_id = if let Some(fingerprint) = fingerprint {
        let mut store = plans
            .lock()
            .map_err(|_| ApiError::internal("Rollback preview store unavailable"))?;
        Some(store.issue(report.session_id.clone(), step, fingerprint)?)
    } else {
        None
    };
    if !report.dry_run {
        state.publish(
            "rewound",
            json!({
                "session_id": report.session_id,
                "restored": report.restored,
                "recreated": report.recreated,
                "trashed": report.trashed,
                "unchanged": report.unchanged,
                "duration_ms": report.duration_ms,
                "workspace_clean": report.workspace_clean,
            }),
        );
    }
    let expires_in_ms = plan_id.as_ref().map(|_| REWIND_PLAN_TTL.as_millis() as u64);
    Ok(Json(RewindResponse {
        report,
        plan_id,
        expires_in_ms,
    }))
}

#[derive(Debug, Deserialize, Default)]
struct HaltBody {
    #[serde(default)]
    actor: Option<String>,
}

async fn api_session_halt(
    State(state): State<ProxyState>,
    PathParam(id): PathParam<String>,
    body: Bytes,
) -> Result<Json<Session>, ApiError> {
    let session = resolve_session(&state, &id)?;
    let request: HaltBody = parse_json_body(&body, Some(HaltBody::default()))?;
    state
        .ledger
        .set_session_status(&session.id, "halted")
        .map_err(ApiError::from)?;
    state.publish(
        "session_halted",
        json!({
            "session_id": session.id,
            "actor": request.actor.unwrap_or_else(|| "web-ui".to_string()),
        }),
    );
    let updated = state
        .ledger
        .get_session(&session.id)
        .map_err(ApiError::from)?
        .ok_or_else(|| {
            ApiError::not_found(
                "SESSION_NOT_FOUND",
                format!("session {} not found", session.id),
            )
        })?;
    Ok(Json(updated))
}

#[derive(Debug, Deserialize)]
struct ApprovalsQuery {
    session_id: Option<String>,
    status: Option<String>,
}

async fn api_list_approvals(
    State(state): State<ProxyState>,
    Query(query): Query<ApprovalsQuery>,
) -> Result<Json<Value>, ApiError> {
    let session_filter: Option<String> = match query.session_id.as_deref().map(str::trim) {
        None | Some("") => None,
        Some("latest") => Some(state.ledger.resolve_session(Some("latest"))?.id),
        Some(other) => Some(other.to_string()),
    };
    let status_filter: Option<String> = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let approvals: Vec<Approval> = state
        .ledger
        .list_approvals(session_filter.as_deref(), status_filter.as_deref())
        .map_err(ApiError::from)?;
    Ok(Json(json!({ "approvals": approvals })))
}

#[derive(Debug, Deserialize)]
struct DecisionBody {
    decision: String,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    halt: Option<bool>,
    /// Optional structured human response. It is stored atomically with the
    /// decision and returned to the waiting agent; it never overrides policy.
    #[serde(default)]
    response: Option<Value>,
}

async fn api_decide_approval(
    State(state): State<ProxyState>,
    PathParam(id): PathParam<String>,
    body: Bytes,
) -> Result<Json<Approval>, ApiError> {
    let request: DecisionBody = parse_json_body(&body, None)?;
    let decision = ApprovalDecision::from_str_loose(&request.decision).ok_or_else(|| {
        ApiError::bad_request(
            "INVALID_DECISION",
            format!(
                "Unknown decision `{}` (expected allow_once, allow_session, or deny).",
                request.decision
            ),
        )
    })?;
    let actor = request.actor.unwrap_or_else(|| "web-ui".to_string());
    let halt = request.halt.unwrap_or(false);
    let response = match request.response {
        Some(value) if !value.is_object() => {
            return Err(ApiError::bad_request(
                "INVALID_APPROVAL_RESPONSE",
                "Approval response must be a JSON object.",
            ));
        }
        Some(value) => {
            let encoded = serde_json::to_vec(&value).map_err(|err| {
                ApiError::bad_request("INVALID_APPROVAL_RESPONSE", err.to_string())
            })?;
            if encoded.len() > MAX_APPROVAL_RESPONSE_BYTES {
                return Err(ApiError::bad_request(
                    "INVALID_APPROVAL_RESPONSE",
                    format!(
                        "Approval response exceeds {MAX_APPROVAL_RESPONSE_BYTES} bytes"
                    ),
                ));
            }
            Some(value)
        }
        None => None,
    };
    let updated = state
        .ledger
        .decide_approval_with_response(&id, decision.as_str(), &actor, halt, response.as_ref())
        .map_err(|err| match err {
            CoreError::NotFound(msg) => ApiError::not_found("APPROVAL_NOT_FOUND", msg),
            CoreError::Conflict(msg) => ApiError::conflict("APPROVAL_ALREADY_DECIDED", msg),
            CoreError::Invalid(msg) => ApiError::bad_request("INVALID_APPROVAL_RESPONSE", msg),
            other => ApiError::internal(other.to_string()),
        })?;
    state.publish("approval_decided", json!({ "approval": updated }));
    Ok(Json(updated))
}

async fn api_stream(
    State(state): State<ProxyState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(64);
    let mut bus_rx = state.bus.subscribe();
    let session_id = state.session_id.clone();

    tokio::spawn(async move {
        let hello = json!({ "session_id": session_id, "version": VERSION });
        if tx
            .send(Ok(Event::default().event("hello").data(hello.to_string())))
            .await
            .is_err()
        {
            return;
        }
        let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
        heartbeat.tick().await;
        loop {
            tokio::select! {
                received = bus_rx.recv() => {
                    match received {
                        Ok(event) => {
                            let data = match serde_json::to_string(&event) {
                                Ok(text) => text,
                                Err(_) => continue,
                            };
                            if tx.send(Ok(Event::default().event("bus").data(data))).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = heartbeat.tick() => {
                    if tx.send(Ok(Event::default().comment("keepalive"))).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    Sse::new(ReceiverStream::new(rx)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

// ---------------------------------------------------------------------------
// Routers
// ---------------------------------------------------------------------------

/// UI + local JSON/SSE API routes with state applied.
pub fn ui_router(state: ProxyState) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/ui", get(index_html))
        .route(
            "/favicon.svg",
            get(|| async { asset_response("favicon.svg") }),
        )
        .route("/assets/{*path}", get(asset_handler))
        .route("/api/health", get(api_health))
        .route("/api/status", get(api_status))
        .route("/api/sessions", get(api_list_sessions))
        .route("/api/sessions/{id}", get(api_get_session))
        .route("/api/sessions/{id}/events", get(api_session_events))
        .route("/api/sessions/{id}/diff", get(api_session_diff))
        .route("/api/sessions/{id}/rewind", post(api_session_rewind))
        .route("/api/sessions/{id}/halt", post(api_session_halt))
        .route("/api/approvals", get(api_list_approvals))
        .route("/api/approvals/{id}/decision", post(api_decide_approval))
        .route("/api/stream", get(api_stream))
        .fallback(fallback)
        .layer(Extension(Arc::new(Mutex::new(RewindPlans::default()))))
        .with_state(state)
}

/// Combined router: LLM proxy routes (`/health`, `/v1/{provider}/*`) plus the
/// embedded inspector and local API.
pub fn full_router(state: ProxyState) -> Router {
    proxy_router(state.clone()).merge(ui_router(state))
}

/// Serve the combined proxy + UI router on an already-bound listener.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: ProxyState,
) -> Result<(), std::io::Error> {
    axum::serve(listener, full_router(state)).await
}

#[cfg(test)]
mod rewind_plan_tests {
    use super::*;

    #[test]
    fn receipt_expiry_replay_and_wrong_session_are_rejected() {
        let mut store = RewindPlans::default();
        let id = store.issue("s_a".into(), None, "digest".into()).unwrap();
        assert!(store.consume(&id, "s_b", None).is_err());
        assert!(store.consume(&id, "s_a", None).is_err());
        let id = store.issue("s_a".into(), Some(3), "digest".into()).unwrap();
        assert!(store.consume(&id, "s_a", None).is_err());
        let id = store.issue("s_a".into(), None, "digest".into()).unwrap();
        store.plans.get_mut(&id).unwrap().expires_at = Instant::now();
        assert!(store.consume(&id, "s_a", None).is_err());
        let id = store.issue("s_a".into(), None, "digest".into()).unwrap();
        assert_eq!(
            store.consume(&id, "s_a", None).unwrap().fingerprint,
            "digest"
        );
        assert!(store.consume(&id, "s_a", None).is_err());
    }

    #[test]
    fn bounded_store_prunes_expired_receipts_without_evicting_live_ones() {
        let mut store = RewindPlans::default();
        for _ in 0..REWIND_PLAN_CAP {
            store.issue("s_a".into(), None, "digest".into()).unwrap();
        }
        assert!(store.issue("s_a".into(), None, "digest".into()).is_err());
        assert_eq!(store.plans.len(), REWIND_PLAN_CAP);
        store.plans.values_mut().next().unwrap().expires_at = Instant::now();
        assert!(store.issue("s_a".into(), None, "digest".into()).is_ok());
        assert_eq!(store.plans.len(), REWIND_PLAN_CAP);
    }
}
