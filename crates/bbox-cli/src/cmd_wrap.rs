// SPDX-License-Identifier: Apache-2.0
use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use bbox_core::{ensure_home, short_hash, Ledger};
use bbox_proxy::{ProxyState, RuntimeOptions};
use bbox_snapshot::SnapshotEngine;
use tokio::process::Command;

use crate::cmd_serve::spawn_server;
use crate::helpers::{
    bind_local, detect_harness, fmt_usd, load_effective_policy, new_session_id, resolve_workspace,
};
use crate::tty_prompt::spawn_tty_prompt;
use crate::WrapArgs;

pub async fn run(args: WrapArgs) -> Result<i32> {
    let workspace = resolve_workspace(args.workspace.as_deref())?;
    let home = ensure_home()?;
    let (config, _source) = load_effective_policy(&args.policy, args.budget)?;
    let session_id = new_session_id();
    let (harness, command) = detect_harness(&args.command, args.session_name.as_deref());

    // Persist the effective policy so child MCP shims enforce exactly the same rules.
    let session_dir = home.join("sessions").join(&session_id);
    fs::create_dir_all(&session_dir)?;
    let policy_path = session_dir.join("policy.yaml");
    fs::write(&policy_path, config.to_yaml_string()?).context("failed to write session policy")?;

    let ledger = Arc::new(Ledger::open(&home)?);
    let state = ProxyState::new(RuntimeOptions {
        home: Some(home.clone()),
        workspace_root: workspace.clone(),
        session_id: Some(session_id.clone()),
        harness: harness.clone(),
        policy_config: Some(config),
        budget_override: None,
        upstream_overrides: HashMap::new(),
        approval_timeout: None,
    })
    .context("failed to initialize BLACKBOX runtime")?;

    // Baseline snapshot + filesystem watcher.
    let mut snapshot: Option<(Arc<SnapshotEngine>, bbox_snapshot::WatcherHandle)> = None;
    if !args.no_snapshot {
        let engine = Arc::new(
            SnapshotEngine::open(&home, &workspace, ledger.clone(), &session_id)
                .context("failed to initialize shadow filesystem snapshots")?,
        );
        let baseline = engine
            .begin_session()
            .context("failed to capture workspace baseline")?;
        let watcher = engine
            .start_watcher()
            .context("failed to start workspace watcher")?;
        snapshot = Some((engine, watcher));
        eprintln!(
            "[BLACKBOX] baseline: {} files snapshotted ({} blobs, {} large files skipped) in {} ms",
            baseline.tracked_files,
            baseline.blobs_stored,
            baseline.skipped_large,
            baseline.duration_ms
        );
    }

    let (listener, port) = bind_local("127.0.0.1", args.port).await?;
    let server = spawn_server(listener, state.clone(), !args.no_ui);
    let base = format!("http://127.0.0.1:{port}");

    // Interactive terminal approvals run whenever a controlling TTY exists, even with
    // --no-ui: the Web Inspector is optional, the approval gate is not.
    let stop = Arc::new(AtomicBool::new(false));
    let _tty = spawn_tty_prompt(
        ledger.clone(),
        session_id.clone(),
        snapshot.as_ref().map(|(engine, _)| engine.clone()),
        stop.clone(),
    );

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..])
        .current_dir(&workspace)
        .env("BBOX_HOME", &home)
        .env("BBOX_SESSION_ID", &session_id)
        .env("BBOX_PROXY_URL", &base)
        .env("BBOX_POLICY_FILE", &policy_path)
        .env("BBOX_WORKSPACE", &workspace)
        .env("OPENAI_BASE_URL", format!("{base}/v1/openai/v1"))
        .env("ANTHROPIC_BASE_URL", format!("{base}/v1/anthropic"))
        .env("GEMINI_API_BASE_URL", format!("{base}/v1/gemini"))
        .env("XAI_BASE_URL", format!("{base}/v1/xai"))
        .env("OPENROUTER_BASE_URL", format!("{base}/v1/openrouter/v1"))
        .env("BBOX_BEDROCK_BASE_URL", format!("{base}/v1/bedrock"));
    if let Ok(exe) = std::env::current_exe() {
        cmd.env("BBOX_BIN", exe);
    }

    println!(
        "BLACKBOX v{} wrapping `{}` as harness `{harness}`",
        bbox_core::VERSION,
        command.join(" ")
    );
    println!("  Session   : {session_id}");
    println!(
        "  Policy    : {} (budget ${:.2})",
        args.policy,
        state.policy.config().budget.max_session_usd
    );
    println!("  Workspace : {}", workspace.display());
    if args.no_ui {
        println!("  Proxy     : {base} (Web Inspector disabled)");
    } else {
        println!("  Inspector : {base}");
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            stop.store(true, Ordering::SeqCst);
            server.abort();
            if let Some((engine, watcher)) = snapshot {
                let _ = engine.refresh();
                drop(watcher);
            }
            let _ = ledger.end_session(&session_id, "failed", None);
            bail!("failed to start `{}`: {err}", command[0]);
        }
    };

    let status = child
        .wait()
        .await
        .context("failed to wait for wrapped command")?;
    let exit_code = status.code().unwrap_or(1);
    stop.store(true, Ordering::SeqCst);

    // Final refresh so trailing edits are captured even if the watcher has not fired yet.
    if let Some((engine, watcher)) = snapshot {
        if let Err(err) = engine.refresh() {
            eprintln!("[BLACKBOX] final snapshot refresh failed: {err}");
        }
        drop(watcher);
    }
    server.abort();

    let halted = ledger.session_halted(&session_id).unwrap_or(false);
    let final_status = if halted {
        "halted"
    } else if exit_code == 0 {
        "completed"
    } else {
        "failed"
    };
    ledger.end_session(&session_id, final_status, None)?;
    print_summary(&state, &ledger, &session_id, final_status, port, args.no_ui);
    Ok(exit_code)
}

fn print_summary(
    state: &ProxyState,
    ledger: &Ledger,
    session_id: &str,
    status: &str,
    port: u16,
    no_ui: bool,
) {
    let stats = match ledger.session_stats(session_id) {
        Ok(stats) => stats,
        Err(err) => {
            eprintln!("[BLACKBOX] could not load session stats: {err}");
            return;
        }
    };
    let max_budget = state.policy.config().budget.max_session_usd;
    let snapshots = ledger.list_file_snapshots(session_id).unwrap_or_default();
    let touched = snapshots
        .iter()
        .filter(|s| {
            let changed = s.state_after.as_deref() != Some(s.state_before.as_str())
                || s.sha256_after != s.sha256_before;
            s.state_after.is_some() && changed
        })
        .count();
    let touched = if touched == 0 {
        // state_after == "present" and state_before == "present" with identical hash yields changed=false,
        // handled above; created/deleted rows are counted when state_after is set.
        snapshots
            .iter()
            .filter(|s| s.state_before == "absent" && s.state_after.is_some())
            .count()
    } else {
        touched
    };
    let chain_text = if stats.chain.valid {
        format!(
            "verified ({} events, head {})",
            stats.chain.events,
            short_hash(&stats.chain.head_hash)
        )
    } else {
        format!(
            "BROKEN: {}",
            stats.chain.error.as_deref().unwrap_or("unknown error")
        )
    };
    println!();
    println!("┌─ BLACKBOX session summary ─────────────────────────────────────");
    println!("│ Session : {session_id}");
    println!("│ Harness : {}", stats.session.harness);
    println!("│ Status  : {status}");
    println!(
        "│ Cost    : {} of {} budget ({} in / {} out tokens)",
        fmt_usd(stats.session.total_cost_usd),
        fmt_usd(max_budget),
        stats.session.total_tokens_in,
        stats.session.total_tokens_out
    );
    println!(
        "│ Calls   : {} LLM, {} tool, {} DLP redaction(s)",
        stats.llm_calls, stats.tool_calls, stats.redacted_count
    );
    println!(
        "│ Files   : {} baselined, {} touched",
        snapshots.len(),
        touched
    );
    println!("│ Ledger  : chain {chain_text}");
    println!("│ Rewind  : bbox rewind {session_id}   (or: bbox rewind latest)");
    if no_ui {
        println!("│ Proxy   : http://127.0.0.1:{port}");
    } else {
        println!("│ UI      : http://127.0.0.1:{port} (stopped with session)");
    }
    println!("└────────────────────────────────────────────────────────────────");
}
