// SPDX-License-Identifier: Apache-2.0
use std::fs;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use bbox_core::{ApprovalKind, NewEvent};
use bbox_policy::PolicyConfig;
use bbox_proxy::{ProxyState, RuntimeOptions};
use bbox_snapshot::SnapshotEngine;
use bbox_ui::full_router;
use serde_json::{json, Value};
use tower::ServiceExt;

struct Ctx {
    _home: tempfile::TempDir,
    ws: tempfile::TempDir,
    state: ProxyState,
    router: Router,
}

fn setup() -> Ctx {
    let home = tempfile::tempdir().expect("home tempdir");
    let ws = tempfile::tempdir().expect("workspace tempdir");
    let state = ProxyState::new(RuntimeOptions {
        home: Some(home.path().to_path_buf()),
        workspace_root: ws.path().to_path_buf(),
        harness: "ui-test".to_string(),
        policy_config: Some(PolicyConfig::preset("balanced").expect("balanced preset")),
        ..Default::default()
    })
    .expect("proxy state");
    let router = full_router(state.clone());
    Ctx {
        _home: home,
        ws,
        state,
        router,
    }
}

async fn read_body(resp: Response) -> Vec<u8> {
    to_bytes(resp.into_body(), 32 * 1024 * 1024)
        .await
        .expect("body collect")
        .to_vec()
}

async fn get_raw(router: &Router, uri: &str) -> (StatusCode, Option<String>, Vec<u8>) {
    let resp = router
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .expect("oneshot");
    let status = resp.status();
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let bytes = read_body(resp).await;
    (status, ct, bytes)
}

async fn get_json(router: &Router, uri: &str) -> (StatusCode, Value) {
    let (status, _, bytes) = get_raw(router, uri).await;
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn post_raw(router: &Router, uri: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = read_body(resp).await;
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn post_json(router: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    post_raw(router, uri, body.to_string().into_bytes()).await
}

#[tokio::test]
async fn serves_embedded_assets() {
    let ctx = setup();

    let (status, ct, body) = get_raw(&ctx.router, "/").await;
    assert_eq!(status, StatusCode::OK);
    let ct = ct.unwrap_or_default();
    assert!(ct.starts_with("text/html"), "content-type: {ct}");
    let html = String::from_utf8(body).expect("html utf8");
    assert!(html.contains("BLACKBOX"));
    assert!(
        html.contains("#FF8A3D"),
        "index must carry the solar accent"
    );
    assert!(html.contains("/assets/app.js"));
    assert!(html.contains("/assets/styles.css"));
    assert!(
        !html.contains("fonts.googleapis.com"),
        "no runtime CDN dependency"
    );
    assert!(!html.contains("cdn.jsdelivr"), "no runtime CDN dependency");

    let (status, ct, body) = get_raw(&ctx.router, "/assets/styles.css").await;
    assert_eq!(status, StatusCode::OK);
    assert!(ct.unwrap_or_default().starts_with("text/css"));
    let css = String::from_utf8(body).expect("css utf8");
    assert!(css.contains("#010207"));
    assert!(css.contains("#FF8A3D"));
    assert!(css.contains("/assets/fonts/fonts.css"));

    let (status, ct, body) = get_raw(&ctx.router, "/assets/app.js").await;
    assert_eq!(status, StatusCode::OK);
    assert!(ct.unwrap_or_default().contains("javascript"));
    let js = String::from_utf8(body).expect("js utf8");
    assert!(js.len() > 2000);
    assert!(js.contains("EventSource"));
    assert!(js.contains("/api/approvals"));

    let (status, ct, body) = get_raw(&ctx.router, "/assets/fonts/fonts.css").await;
    assert_eq!(status, StatusCode::OK);
    assert!(ct.unwrap_or_default().starts_with("text/css"));
    assert!(String::from_utf8_lossy(&body).contains("JetBrains Mono"));

    let (status, ct, body) =
        get_raw(&ctx.router, "/assets/fonts/jetbrains-mono-latin-var.woff2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct.unwrap_or_default(), "font/woff2");
    assert!(body.len() > 5000);

    let (status, ct, _) = get_raw(&ctx.router, "/favicon.svg").await;
    assert_eq!(status, StatusCode::OK);
    assert!(ct.unwrap_or_default().contains("svg"));

    let (status, value) = get_json(&ctx.router, "/assets/does-not-exist.js").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["error"]["code"], "NOT_FOUND");

    let (status, value) = get_json(&ctx.router, "/definitely-not-a-route").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["error"]["code"], "NOT_FOUND");
}

#[tokio::test]
async fn status_sessions_and_events_api() {
    let ctx = setup();

    let (status, value) = get_json(&ctx.router, "/api/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
    assert_eq!(value["service"], "blackbox-ui");

    let (status, value) = get_json(&ctx.router, "/api/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["name"], "BLACKBOX");
    assert_eq!(value["telemetry"], false);
    assert_eq!(value["session_id"], ctx.state.session_id);
    assert_eq!(value["harness"], "ui-test");
    assert_eq!(value["policy_profile"], "balanced");
    assert_eq!(value["budget"]["max_session_usd"], 5.0);
    assert_eq!(value["budget"]["allowed"], true);
    assert_eq!(value["counters"]["sessions"], 1);
    assert_eq!(value["counters"]["events"], 0);

    let (status, value) = get_json(&ctx.router, "/api/sessions").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["active_session_id"], ctx.state.session_id);
    let sessions = value["sessions"].as_array().expect("sessions array");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["session"]["id"], ctx.state.session_id);
    assert_eq!(sessions[0]["chain_valid"], true);
    assert_eq!(sessions[0]["events_count"], 0);

    let seq1 = ctx
        .state
        .ledger
        .append_event(
            NewEvent::new(&ctx.state.session_id, "tool_call")
                .tool_name("shell.exec")
                .decision("block")
                .payload(json!({"rule": "destructive_shell_gate", "reason": "test"})),
        )
        .expect("append tool event");
    let seq2 = ctx
        .state
        .ledger
        .append_event(
            NewEvent::new(&ctx.state.session_id, "llm_call")
                .provider("openai")
                .model("gpt-4o")
                .decision("allow")
                .usage(1000, 500, 0.0075)
                .payload(json!({"stream": true, "status": 200})),
        )
        .expect("append llm event");
    assert_eq!(seq2.seq, seq1.seq + 1);

    let (status, value) = get_json(
        &ctx.router,
        &format!("/api/sessions/{}", ctx.state.session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["session"]["id"], ctx.state.session_id);
    assert_eq!(value["events"].as_array().unwrap().len(), 2);
    assert_eq!(value["chain"]["valid"], true);
    assert_eq!(value["chain"]["events"], 2);
    assert_eq!(value["stats"]["tool_calls"], 1);
    assert_eq!(value["stats"]["llm_calls"], 1);
    assert_eq!(value["pending_approvals"].as_array().unwrap().len(), 0);

    let (status, value) = get_json(&ctx.router, "/api/sessions/latest/events?last=1").await;
    assert_eq!(status, StatusCode::OK);
    let events = value["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["seq"], seq2.seq);
    assert_eq!(events[0]["kind"], "llm_call");

    let (status, value) = get_json(&ctx.router, "/api/sessions/s_missing").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["error"]["code"], "SESSION_NOT_FOUND");
}

#[tokio::test]
async fn approval_decision_flow() {
    let ctx = setup();

    let pending = ctx
        .state
        .approvals
        .request(
            &ctx.state.session_id,
            "shell.exec",
            "rm -rf ./sandbox-prod",
            "Destructive or irreversible shell command",
            r#"{"command":"rm -rf ./sandbox-prod"}"#,
            Some("destructive_shell_gate"),
        )
        .expect("create approval");

    let (status, value) = get_json(&ctx.router, "/api/approvals?status=pending").await;
    assert_eq!(status, StatusCode::OK);
    let list = value["approvals"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], pending.id);
    assert_eq!(list[0]["tool_name"], "shell.exec");
    assert_eq!(list[0]["rule_name"], "destructive_shell_gate");

    let (status, value) = get_json(
        &ctx.router,
        "/api/approvals?status=pending&session_id=latest",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["approvals"].as_array().unwrap().len(), 1);

    // Invalid decision string.
    let (status, value) = post_json(
        &ctx.router,
        &format!("/api/approvals/{}/decision", pending.id),
        json!({"decision": "maybe"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_DECISION");

    // Malformed body.
    let (status, value) = post_raw(
        &ctx.router,
        &format!("/api/approvals/{}/decision", pending.id),
        b"not-json".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_BODY");

    // Unknown approval.
    let (status, value) = post_json(
        &ctx.router,
        "/api/approvals/apr_missing/decision",
        json!({"decision": "allow_once"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["error"]["code"], "APPROVAL_NOT_FOUND");

    // Approve once.
    let (status, value) = post_json(
        &ctx.router,
        &format!("/api/approvals/{}/decision", pending.id),
        json!({"decision": "allow_once", "actor": "test"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "approved");
    assert_eq!(value["decision"], "allow_once");
    assert_eq!(value["decided_by"], "test");
    assert!(value["decided_at_ms"].is_number());

    // Second decision conflicts.
    let (status, value) = post_json(
        &ctx.router,
        &format!("/api/approvals/{}/decision", pending.id),
        json!({"decision": "deny"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "APPROVAL_ALREADY_DECIDED");

    let (status, value) = get_json(&ctx.router, "/api/approvals?status=pending").await;
    assert_eq!(status, StatusCode::OK);
    assert!(value["approvals"].as_array().unwrap().is_empty());
    let (_, value) = get_json(&ctx.router, "/api/approvals").await;
    assert_eq!(value["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(value["approvals"][0]["status"], "approved");

    // A second approval denied with halt freezes the session and proxy calls.
    let second = ctx
        .state
        .approvals
        .request(
            &ctx.state.session_id,
            "shell.exec",
            "curl -X POST https://api.stripe.com/v1/charges",
            "Billing mutation",
            r#"{"command":"curl -X POST https://api.stripe.com/v1/charges"}"#,
            Some("stripe_billing_mutations"),
        )
        .expect("second approval");
    let (status, value) = post_json(
        &ctx.router,
        &format!("/api/approvals/{}/decision", second.id),
        json!({"decision": "deny", "halt": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "denied");
    let session = ctx
        .state
        .ledger
        .get_session(&ctx.state.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(session.status, "halted");

    // Proxy route on the same router rejects calls for the halted session.
    let req = Request::builder()
        .method("POST")
        .uri("/v1/openai/v1/chat/completions")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"model":"gpt-4o","messages":[]}"#))
        .unwrap();
    let resp = ctx.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::LOCKED);
    let bytes = read_body(resp).await;
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["error"]["code"], "BLACKBOX_SESSION_HALTED");
}

#[tokio::test]
async fn approval_response_round_trips_and_typed_kind_is_exposed() {
    let ctx = setup();
    let plan = ctx
        .state
        .approvals
        .request_typed(
            &ctx.state.session_id,
            ApprovalKind::Plan,
            "plan_review",
            "Review the release plan",
            "Plan approval required",
            r#"{"plan":"1. Test\n2. Stage\n3. Verify"}"#,
            Some("release_plan_review"),
            None,
        )
        .expect("typed plan approval");
    assert_eq!(plan.kind, ApprovalKind::Plan);

    let response = json!({
        "version": 1,
        "kind": "plan",
        "decision": "allow_once",
        "feedback": {"sentiment": "accepted", "note": "Proceed only after managed tests."}
    });
    let (status, value) = post_json(
        &ctx.router,
        &format!("/api/approvals/{}/decision", plan.id),
        json!({"decision": "allow_once", "actor": "synthetic-human", "response": response}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["kind"], "plan");
    let stored: Value = serde_json::from_str(value["response_json"].as_str().unwrap()).unwrap();
    assert_eq!(stored["feedback"]["note"], "Proceed only after managed tests.");

    let (status, value) = get_json(&ctx.router, "/api/approvals").await;
    assert_eq!(status, StatusCode::OK);
    let row = &value["approvals"][0];
    assert_eq!(row["kind"], "plan");
    let reread: Value = serde_json::from_str(row["response_json"].as_str().unwrap()).unwrap();
    assert_eq!(reread["feedback"]["sentiment"], "accepted");
}

#[tokio::test]
async fn invalid_or_oversized_responses_leave_gate_pending() {
    let ctx = setup();
    for (index, kind) in [ApprovalKind::Question, ApprovalKind::Plan]
        .into_iter()
        .enumerate()
    {
        let gate = ctx
            .state
            .approvals
            .request_typed(
                &ctx.state.session_id,
                kind,
                "synthetic",
                "Synthetic gate",
                "Synthetic reason",
                "{}",
                Some("synthetic_rule"),
                None,
            )
            .expect("typed approval");
        let body = if index == 0 {
            json!({"decision": "allow_once", "response": ["not", "an", "object"]})
        } else {
            json!({"decision": "allow_once", "response": {"text": "x".repeat(40 * 1024)}})
        };
        let (status, value) = post_json(
            &ctx.router,
            &format!("/api/approvals/{}/decision", gate.id),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], "INVALID_APPROVAL_RESPONSE");
        let after = ctx
            .state
            .ledger
            .get_approval(&gate.id)
            .unwrap()
            .unwrap();
        assert!(after.is_pending());
        assert!(after.response_json.is_none());
    }
}

#[tokio::test]
async fn halt_endpoint_accepts_empty_body_and_unknown_session_404s() {
    let ctx = setup();

    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/sessions/{}/halt", ctx.state.session_id))
        .body(Body::empty())
        .unwrap();
    let resp = ctx.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = read_body(resp).await;
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["id"], ctx.state.session_id);
    assert_eq!(value["status"], "halted");

    let (status, value) = post_json(&ctx.router, "/api/sessions/s_missing/halt", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["error"]["code"], "SESSION_NOT_FOUND");
}

#[tokio::test]
async fn diff_and_rewind_endpoints() {
    let ctx = setup();
    let ws = ctx.ws.path();
    fs::write(ws.join("a.txt"), "alpha\n").unwrap();
    fs::write(ws.join("del.txt"), "delete me\n").unwrap();
    fs::write(ws.join("stay.txt"), "unchanged\n").unwrap();

    let engine = SnapshotEngine::open(
        &ctx.state.home,
        ws,
        ctx.state.ledger.clone(),
        &ctx.state.session_id,
    )
    .expect("snapshot engine");
    engine.begin_session().expect("begin session");

    fs::write(ws.join("a.txt"), "alpha changed\n").unwrap();
    fs::remove_file(ws.join("del.txt")).unwrap();
    fs::write(ws.join("new.txt"), "fresh file\n").unwrap();
    engine.refresh().expect("refresh");

    let sid = &ctx.state.session_id;
    let (status, diff) = get_json(&ctx.router, &format!("/api/sessions/{sid}/diff")).await;
    assert_eq!(status, StatusCode::OK, "diff response: {diff}");
    assert_eq!(diff["stats"]["modified"], 1);
    assert_eq!(diff["stats"]["created"], 1);
    assert_eq!(diff["stats"]["deleted"], 1);
    assert_eq!(diff["modified"][0]["path"], "a.txt");
    assert_eq!(diff["created"][0]["path"], "new.txt");
    assert_eq!(diff["deleted"][0]["path"], "del.txt");
    let unified = diff["unified"].as_str().unwrap();
    assert!(unified.contains("-alpha"));
    assert!(unified.contains("+alpha changed"));

    // Dry-run does not touch the workspace.
    let (status, report) = post_json(
        &ctx.router,
        &format!("/api/sessions/{sid}/rewind"),
        json!({"dry_run": true}),
    )
    .await;
    // Direct clients may not bypass the reviewed preview.
    let (missing_status, rejected) = post_json(
        &ctx.router,
        &format!("/api/sessions/{sid}/rewind"),
        json!({"dry_run": false}),
    )
    .await;
    assert_eq!(missing_status, StatusCode::CONFLICT);
    assert_eq!(rejected["error"]["code"], "REWIND_PLAN_REQUIRED");
    assert_eq!(
        fs::read_to_string(ws.join("a.txt")).unwrap(),
        "alpha changed\n"
    );

    #[cfg(not(unix))]
    {
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(report["error"]["code"], "REWIND_IDENTITY_UNAVAILABLE");
        assert!(ws.join("new.txt").exists());
        assert_eq!(
            fs::read_to_string(ws.join("a.txt")).unwrap(),
            "alpha changed\n"
        );
        assert!(!ws.join("del.txt").exists());
    }

    #[cfg(unix)]
    {
        assert_eq!(status, StatusCode::OK, "dry run: {report}");
        assert_eq!(report["dry_run"], true);
        assert_eq!(report["restored"], 1);
        assert_eq!(report["recreated"], 1);
        assert_eq!(report["trashed"], 1);
        assert!(
            ws.join("new.txt").exists(),
            "dry-run must not delete new files"
        );
        assert_eq!(
            fs::read_to_string(ws.join("a.txt")).unwrap(),
            "alpha changed\n"
        );
        assert!(!ws.join("del.txt").exists());

        let plan_id = report["plan_id"]
            .as_str()
            .expect("server preview receipt")
            .to_string();
        assert_eq!(report["expires_in_ms"], 60_000);

        // Real rewind restores the baseline bit-for-bit.
        let (status, report) = post_json(
            &ctx.router,
            &format!("/api/sessions/{sid}/rewind"),
            json!({"dry_run": false, "plan_id": plan_id}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "rewind: {report}");
        assert_eq!(report["dry_run"], false);
        assert_eq!(report["workspace_clean"], true);
        assert_eq!(report["restored"], 1);
        assert_eq!(report["recreated"], 1);
        assert_eq!(report["trashed"], 1);
        assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "alpha\n");
        assert_eq!(
            fs::read_to_string(ws.join("del.txt")).unwrap(),
            "delete me\n"
        );
        assert_eq!(
            fs::read_to_string(ws.join("stay.txt")).unwrap(),
            "unchanged\n"
        );
        assert!(
            !ws.join("new.txt").exists(),
            "created file must leave the workspace"
        );
        let trashed = ctx.state.home.join("rewound").join(sid).join("new.txt");
        assert!(
            trashed.exists(),
            "created file archived at {}",
            trashed.display()
        );
        assert_eq!(fs::read_to_string(&trashed).unwrap(), "fresh file\n");

        // A used receipt cannot be replayed, and empty body never commits.
        let (status, rejected) = post_json(
            &ctx.router,
            &format!("/api/sessions/{sid}/rewind"),
            json!({"dry_run": false, "plan_id": plan_id}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(rejected["error"]["code"], "REWIND_PLAN_STALE");
    }

    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/sessions/{sid}/rewind"))
        .body(Body::empty())
        .unwrap();
    let resp = ctx.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let bytes = read_body(resp).await;
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["error"]["code"], "REWIND_PLAN_REQUIRED");

    // Malformed rewind body.
    let (status, value) = post_raw(
        &ctx.router,
        &format!("/api/sessions/{sid}/rewind"),
        b"{oops".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_BODY");

    // A session without a shadow-FS baseline gets a friendly 409.
    ctx.state
        .ledger
        .create_session("s_nosnap", "ui-test", ws.to_str().unwrap(), "hash", None)
        .unwrap();
    let (status, value) = get_json(&ctx.router, "/api/sessions/s_nosnap/diff").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "DIFF_UNAVAILABLE");
    let (status, value) = post_json(
        &ctx.router,
        "/api/sessions/s_nosnap/rewind",
        json!({"dry_run": true}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "DIFF_UNAVAILABLE");
}

#[cfg(unix)]
#[tokio::test]
async fn rewind_receipt_rejects_unreviewed_changes_and_is_single_use() {
    let ctx = setup();
    let ws = ctx.ws.path();
    fs::write(ws.join("reviewed.txt"), "baseline").unwrap();
    let engine = SnapshotEngine::open(
        &ctx.state.home,
        ws,
        ctx.state.ledger.clone(),
        &ctx.state.session_id,
    )
    .unwrap();
    engine.begin_session().unwrap();
    fs::write(ws.join("reviewed.txt"), "reviewed change").unwrap();
    let uri = format!("/api/sessions/{}/rewind", ctx.state.session_id);
    let (status, preview) = post_json(&ctx.router, &uri, json!({"dry_run":true})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["restored"], 1);
    assert_eq!(preview["trashed"], 0);
    let first = preview["plan_id"].as_str().unwrap();

    fs::write(ws.join("reviewed.txt"), "unreviewed replacement").unwrap();
    fs::write(ws.join("new-after-preview.txt"), "unreviewed new").unwrap();
    let (status, rejected) =
        post_json(&ctx.router, &uri, json!({"dry_run":false,"plan_id":first})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(rejected["error"]["code"], "REWIND_PLAN_STALE");
    assert_eq!(
        fs::read_to_string(ws.join("reviewed.txt")).unwrap(),
        "unreviewed replacement"
    );
    assert_eq!(
        fs::read_to_string(ws.join("new-after-preview.txt")).unwrap(),
        "unreviewed new"
    );
    assert!(!ctx.state.home.join("rewound").exists());

    let (_, preview) = post_json(&ctx.router, &uri, json!({"dry_run":true})).await;
    let wrong_step = preview["plan_id"].as_str().unwrap();
    let (status, rejected) = post_json(
        &ctx.router,
        &uri,
        json!({"dry_run":false,"step":1,"plan_id":wrong_step}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(rejected["error"]["code"], "REWIND_PLAN_STALE");
    assert_eq!(
        fs::read_to_string(ws.join("new-after-preview.txt")).unwrap(),
        "unreviewed new"
    );

    let (_, preview) = post_json(&ctx.router, &uri, json!({"dry_run":true})).await;
    let id = preview["plan_id"].as_str().unwrap();
    let a = post_json(&ctx.router, &uri, json!({"dry_run":false,"plan_id":id}));
    let b = post_json(&ctx.router, &uri, json!({"dry_run":false,"plan_id":id}));
    let ((sa, ra), (sb, rb)) = tokio::join!(a, b);
    let (success, fail) = if sa == StatusCode::OK {
        assert_eq!(sb, StatusCode::CONFLICT);
        (ra, rb)
    } else {
        assert_eq!(sa, StatusCode::CONFLICT);
        assert_eq!(sb, StatusCode::OK);
        (rb, ra)
    };
    assert_eq!(success["workspace_clean"], true);
    assert_eq!(fail["error"]["code"], "REWIND_PLAN_STALE");
    assert_eq!(
        fs::read_to_string(ws.join("reviewed.txt")).unwrap(),
        "baseline"
    );
    assert!(!ws.join("new-after-preview.txt").exists());
    assert_eq!(
        fs::read_to_string(
            ctx.state
                .home
                .join("rewound")
                .join(&ctx.state.session_id)
                .join("new-after-preview.txt")
        )
        .unwrap(),
        "unreviewed new"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn rewind_receipt_rejects_same_path_new_physical_directory() {
    use std::os::unix::fs::MetadataExt;

    let ctx = setup();
    let ws = ctx.ws.path();
    fs::write(ws.join("file.txt"), "baseline").unwrap();
    let engine = SnapshotEngine::open(
        &ctx.state.home,
        ws,
        ctx.state.ledger.clone(),
        &ctx.state.session_id,
    )
    .unwrap();
    engine.begin_session().unwrap();
    fs::write(ws.join("file.txt"), "reviewed change").unwrap();
    let uri = format!("/api/sessions/{}/rewind", ctx.state.session_id);
    let (status, preview) = post_json(&ctx.router, &uri, json!({"dry_run":true})).await;
    assert_eq!(status, StatusCode::OK);
    let plan_id = preview["plan_id"].as_str().unwrap();
    let before = fs::metadata(ws).unwrap();
    let canonical = fs::canonicalize(ws).unwrap();

    let original = ctx._home.path().join("original-root");
    fs::rename(ws, &original).unwrap();
    fs::create_dir(ws).unwrap();
    fs::copy(original.join("file.txt"), ws.join("file.txt")).unwrap();
    let after = fs::metadata(ws).unwrap();
    assert_eq!(fs::canonicalize(ws).unwrap(), canonical);
    assert_ne!((before.dev(), before.ino()), (after.dev(), after.ino()));
    assert_eq!(
        fs::metadata(original.join("file.txt")).unwrap().mode(),
        fs::metadata(ws.join("file.txt")).unwrap().mode()
    );

    let (status, rejected) = post_json(
        &ctx.router,
        &uri,
        json!({"dry_run":false,"plan_id":plan_id}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(rejected["error"]["code"], "REWIND_PLAN_STALE");
    assert_eq!(
        fs::read_to_string(ws.join("file.txt")).unwrap(),
        "reviewed change"
    );
    assert_eq!(
        fs::read_to_string(original.join("file.txt")).unwrap(),
        "reviewed change"
    );
    assert!(!ctx.state.home.join("rewound").exists());
}

#[tokio::test]
async fn proxy_health_and_unknown_provider_are_merged() {
    let ctx = setup();

    let (status, value) = get_json(&ctx.router, "/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "ok");
    assert_eq!(value["service"], "blackbox");
    assert_eq!(value["proxy"], true);

    let (status, value) = get_json(&ctx.router, "/v1/nope/x").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["error"]["code"], "BLACKBOX_UNKNOWN_PROVIDER");
}
