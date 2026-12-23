// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use bbox_core::{ensure_home, gen_id, Ledger, VERSION};
use bbox_proxy::{proxy_router, ProxyState};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::helpers::{bind_local, build_state, load_effective_policy, resolve_workspace};
use crate::{ProxyArgs, UiArgs};

/// Spawn the HTTP server: embedded UI + proxy routes, or proxy routes only.
pub fn spawn_server(listener: TcpListener, state: ProxyState, embed_ui: bool) -> JoinHandle<()> {
    if embed_ui {
        tokio::spawn(async move {
            if let Err(err) = bbox_ui::serve(listener, state).await {
                eprintln!("[BLACKBOX] server error: {err}");
            }
        })
    } else {
        tokio::spawn(async move {
            let router = proxy_router(state);
            if let Err(err) = axum::serve(listener, router).await {
                eprintln!("[BLACKBOX] server error: {err}");
            }
        })
    }
}

async fn http_get(url: &str) -> Result<(u16, String)> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_millis(500))
        .timeout(Duration::from_secs(3))
        .build()
        .context("failed to build HTTP client")?;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    Ok((status, text))
}

/// Poll `/health` until the freshly started local server answers.
async fn wait_for_health(base_url: &str) -> Result<serde_json::Value> {
    let url = format!("{base_url}/health");
    let mut last_error = String::from("no attempt");
    for _ in 0..60 {
        match http_get(&url).await {
            Ok((200, body)) => {
                let value: serde_json::Value =
                    serde_json::from_str(&body).context("health endpoint returned non-JSON")?;
                if value.get("status").and_then(|v| v.as_str()) == Some("ok") {
                    return Ok(value);
                }
                last_error = format!("unexpected health payload: {body}");
            }
            Ok((code, body)) => last_error = format!("HTTP {code}: {body}"),
            Err(err) => last_error = format!("{err:#}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(anyhow!(
        "server did not become healthy at {url}: {last_error}"
    ))
}

fn local_url(host: &str, port: u16) -> String {
    let h = if host == "0.0.0.0" || host == "::" {
        "127.0.0.1"
    } else {
        host
    };
    if h.contains(':') && !h.starts_with('[') {
        format!("http://[{h}]:{port}")
    } else {
        format!("http://{h}:{port}")
    }
}

pub async fn run_proxy(args: ProxyArgs) -> Result<i32> {
    let workspace = resolve_workspace(args.workspace.as_deref())?;
    let (config, _source) = load_effective_policy(&args.policy, args.budget)?;
    let home = ensure_home()?;
    let state = build_state(&home, &workspace, None, &args.harness, config)?;
    let (listener, port) = bind_local(&args.host, args.port).await?;
    let base = local_url(&args.host, port);
    let embed_ui = !args.no_ui;
    let server = spawn_server(listener, state.clone(), embed_ui);

    if args.dry_run_smoke {
        let health = wait_for_health(&base).await;
        server.abort();
        if let Ok(session) = state.ledger.get_session(&state.session_id) {
            if session.map(|s| s.status == "active").unwrap_or(false) {
                let _ = state
                    .ledger
                    .end_session(&state.session_id, "completed", None);
            }
        }
        let health = health?;
        let out = serde_json::json!({
            "ok": true,
            "service": "blackbox",
            "version": VERSION,
            "url": base,
            "port": port,
            "session_id": state.session_id,
            "ui": embed_ui,
            "health": health,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(0);
    }

    println!("BLACKBOX v{VERSION} proxy listening on {base}");
    if embed_ui {
        println!("  Web Inspector : {base}  (Ctrl+C to stop)");
    } else {
        println!("  Routes        : /v1/openai/* /v1/anthropic/* /v1/gemini/* /v1/xai/* /v1/openrouter/* /v1/bedrock/*");
    }
    println!("  Session       : {}", state.session_id);
    println!("  Ledger        : {}", state.ledger.db_path().display());
    println!(
        "  Policy        : {} (budget ${:.2})",
        state.policy.config().profile.as_deref().unwrap_or("custom"),
        state.policy.config().budget.max_session_usd
    );
    let _ = tokio::signal::ctrl_c().await;
    server.abort();
    if let Ok(Some(session)) = state.ledger.get_session(&state.session_id) {
        if session.status == "active" {
            let _ = state
                .ledger
                .end_session(&state.session_id, "completed", None);
        }
    }
    println!("\nBLACKBOX proxy stopped (session {}).", state.session_id);
    Ok(0)
}

fn existing_or_new_session(
    ledger: &Ledger,
    requested: Option<&str>,
    workspace_fallback: &Path,
) -> Result<(bbox_core::Session, bool, PathBuf)> {
    let existing = match requested {
        Some("latest") | Some("") => ledger.latest_session()?,
        Some(id) => match ledger.get_session(id)? {
            Some(s) => Some(s),
            None => bail!("session `{id}` not found in {}", ledger.db_path().display()),
        },
        None => ledger.latest_session()?,
    };
    match existing {
        Some(session) => {
            let cwd = PathBuf::from(&session.cwd);
            let ws = if cwd.is_dir() {
                cwd
            } else {
                workspace_fallback.to_path_buf()
            };
            Ok((session, false, ws))
        }
        None => {
            let sid = gen_id("s");
            let ws = workspace_fallback.to_path_buf();
            let session = ledger.create_session(&sid, "ui", &ws.to_string_lossy(), "", None)?;
            Ok((session, true, ws))
        }
    }
}

pub async fn run_ui(args: UiArgs) -> Result<i32> {
    let home = ensure_home()?;
    let ledger = Ledger::open(&home)?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (session, created_new, default_ws) =
        existing_or_new_session(&ledger, args.session.as_deref(), &cwd)?;
    let workspace = match &args.workspace {
        Some(ws) => resolve_workspace(Some(ws))?,
        None => default_ws,
    };

    let config = match &args.policy {
        Some(spec) => load_effective_policy(spec, args.budget)?.0,
        None => {
            let stored = home.join("sessions").join(&session.id).join("policy.yaml");
            if stored.is_file() {
                load_effective_policy(&stored.to_string_lossy(), args.budget)?.0
            } else {
                load_effective_policy("balanced", args.budget)?.0
            }
        }
    };
    let state = build_state(
        &home,
        &workspace,
        Some(session.id.clone()),
        &session.harness,
        config,
    )?;

    if args.headless_smoke {
        // Ephemeral port so the smoke check never collides with a running inspector.
        let (listener, port) = bind_local("127.0.0.1", 0).await?;
        let base = format!("http://127.0.0.1:{port}");
        let server = spawn_server(listener, state.clone(), true);
        let index = http_get(&format!("{base}/")).await;
        let status_resp = http_get(&format!("{base}/api/status")).await;
        let health_resp = http_get(&format!("{base}/api/health")).await;
        server.abort();

        let (index_code, index_body) = index?;
        let index_ok = index_code == 200 && index_body.contains("BLACKBOX");
        let (status_code, status_body) = status_resp?;
        let status_json: serde_json::Value = serde_json::from_str(&status_body).unwrap_or_default();
        let status_ok = status_code == 200
            && status_json.get("name").and_then(|v| v.as_str()) == Some("BLACKBOX")
            && status_json.get("telemetry").and_then(|v| v.as_bool()) == Some(false);
        let (health_code, _health_body) = health_resp?;
        let health_ok = health_code == 200;
        if created_new {
            let _ = state.ledger.end_session(&session.id, "completed", None);
        }
        let ok = index_ok && status_ok && health_ok;
        let out = serde_json::json!({
            "ok": ok,
            "service": "blackbox-ui",
            "version": VERSION,
            "ui_url": base,
            "port": port,
            "session_id": session.id,
            "checks": {
                "embedded_index": index_ok,
                "api_status": status_ok,
                "api_health": health_ok
            }
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(if ok { 0 } else { 1 });
    }

    let (listener, port) = bind_local(&args.host, args.port).await?;
    let base = local_url(&args.host, port);
    let server = spawn_server(listener, state.clone(), true);
    println!("BLACKBOX v{VERSION} Local Web Inspector → {base}");
    println!("  Session : {} ({})", session.id, session.harness);
    println!("  UI      : {base}");
    println!("  Proxy   : {base}/v1/openai/*  (set OPENAI_BASE_URL={base}/v1/openai/v1)");
    println!("  Ledger  : {}", state.ledger.db_path().display());
    println!("  Press Ctrl+C to stop.");
    let _ = tokio::signal::ctrl_c().await;
    server.abort();
    if created_new {
        let _ = state.ledger.end_session(&session.id, "completed", None);
    }
    println!("\nBLACKBOX Web Inspector stopped.");
    Ok(0)
}
