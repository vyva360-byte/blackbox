// SPDX-License-Identifier: Apache-2.0
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use bbox_core::{now_ms, sha256_hex, short_hash, Ledger, Session, VERSION};
use bbox_policy::PolicyConfig;
use bbox_proxy::Upstreams;
use bbox_snapshot::SnapshotEngine;

use crate::helpers::{fmt_ts, fmt_usd, open_default_ledger, preview, resolve_workspace};
use crate::{ApproveArgs, DiffArgs, DoctorArgs, ExportArgs, LogArgs, RewindArgs};

fn snapshot_engine(ledger: &Arc<Ledger>, home: &Path, session: &Session) -> Result<SnapshotEngine> {
    let workspace = PathBuf::from(&session.cwd);
    if !workspace.is_dir() {
        bail!(
            "workspace `{}` for session {} no longer exists",
            workspace.display(),
            session.id
        );
    }
    Ok(SnapshotEngine::open(
        home,
        &workspace,
        ledger.clone(),
        &session.id,
    )?)
}

// ---------------------------------------------------------------------------
// log
// ---------------------------------------------------------------------------

pub fn run_log(args: LogArgs) -> Result<i32> {
    let (_home, ledger) = open_default_ledger()?;
    let events = match &args.session {
        Some(reference) => {
            let session = ledger.resolve_session(Some(reference))?;
            ledger.list_events(&session.id, Some(args.last))?
        }
        None => ledger.recent_events(args.last)?,
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&events)?);
        return Ok(0);
    }
    if events.is_empty() {
        println!("No events recorded yet.");
        return Ok(0);
    }
    for event in &events {
        let target = event
            .model
            .as_deref()
            .map(|m| m.to_string())
            .or_else(|| event.tool_name.clone())
            .unwrap_or_else(|| "-".to_string());
        let mut line = format!(
            "[{}] #{:<4} {} {} decision={} {}",
            fmt_ts(event.ts_ms),
            event.seq,
            event.session_id,
            event.kind,
            event.decision,
            target
        );
        if let Some(provider) = &event.provider {
            line.push_str(&format!(" provider={provider}"));
        }
        if event.tokens_in > 0 || event.tokens_out > 0 {
            line.push_str(&format!(" tokens={}/{}", event.tokens_in, event.tokens_out));
        }
        if event.cost_usd > 0.0 {
            line.push_str(&format!(" cost={}", fmt_usd(event.cost_usd)));
        }
        if event.redacted_count > 0 {
            line.push_str(&format!(" redacted={}", event.redacted_count));
        }
        line.push_str(&format!(" hash={}", short_hash(&event.event_hash)));
        println!("{line}");
        if !event.payload_json.is_empty() && event.payload_json != "null" {
            println!("       payload: {}", preview(&event.payload_json, 220));
        }
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// diff
// ---------------------------------------------------------------------------

pub fn run_diff(args: DiffArgs) -> Result<i32> {
    let (home, ledger) = open_default_ledger()?;
    let ledger = Arc::new(ledger);
    let session = ledger.resolve_session(Some(&args.session))?;
    let engine = snapshot_engine(&ledger, &home, &session)?;
    let diff = engine.diff(args.step)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
        return Ok(0);
    }
    println!("Session {} — {}", diff.session_id, diff.workspace_root);
    println!(
        "Modified: {}  Created: {}  Deleted: {}  (+{} -{})",
        diff.stats.modified,
        diff.stats.created,
        diff.stats.deleted,
        diff.stats.additions,
        diff.stats.deletions
    );
    if diff.modified.is_empty() && diff.created.is_empty() && diff.deleted.is_empty() {
        println!("No changes relative to the session baseline.");
        return Ok(0);
    }
    for file in diff
        .modified
        .iter()
        .chain(diff.created.iter())
        .chain(diff.deleted.iter())
    {
        println!(
            "  [{}] {} (+{} -{}){}",
            file.status,
            file.path,
            file.additions,
            file.deletions,
            if file.binary { " (binary)" } else { "" }
        );
    }
    if !diff.unified.trim().is_empty() {
        println!();
        print!("{}", diff.unified);
        if !diff.unified.ends_with('\n') {
            println!();
        }
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// rewind
// ---------------------------------------------------------------------------

pub fn run_rewind(args: RewindArgs) -> Result<i32> {
    let (home, ledger) = open_default_ledger()?;
    let ledger = Arc::new(ledger);
    let session = ledger.resolve_session(Some(&args.session))?;
    let engine = snapshot_engine(&ledger, &home, &session)?;
    let report = engine.rewind(args.step, args.dry_run)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(0);
    }
    println!(
        "Rewind {} — {}{} in {} ms",
        report.session_id,
        if report.dry_run { "DRY RUN " } else { "" },
        if report.dry_run { "plan" } else { "applied" },
        report.duration_ms
    );
    println!(
        "  restored: {}  recreated: {}  trashed: {}  unchanged: {}",
        report.restored, report.recreated, report.trashed, report.unchanged
    );
    for action in &report.actions {
        if action.action == "unchanged" {
            continue;
        }
        let detail = action
            .detail
            .as_deref()
            .map(|d| format!("  ({d})"))
            .unwrap_or_default();
        println!("  [{:<8}] {}{}", action.action, action.path, detail);
    }
    if report.dry_run {
        println!("Dry run only — no files were changed. Re-run without --dry-run to apply.");
    } else {
        println!(
            "Workspace clean: {}  (new files are archived under {})",
            if report.workspace_clean {
                "yes"
            } else {
                "NO — check actions above"
            },
            engine.rewound_dir().display()
        );
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

pub fn run_doctor(args: DoctorArgs) -> Result<i32> {
    let home = bbox_core::ensure_home()?;
    let mut ok = true;
    let mut problems: Vec<String> = Vec::new();

    let ledger = match Ledger::open(&home) {
        Ok(ledger) => ledger,
        Err(err) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": false,
                        "version": VERSION,
                        "home": home.to_string_lossy(),
                        "error": format!("cannot open ledger: {err}"),
                    }))?
                );
            } else {
                println!("BLACKBOX doctor v{VERSION}");
                println!(
                    "[FAIL] ledger: cannot open {}: {err}",
                    home.join("ledger.db").display()
                );
            }
            return Ok(1);
        }
    };

    let journal_mode = ledger
        .journal_mode()
        .unwrap_or_else(|_| "unknown".to_string());
    if journal_mode != "wal" {
        ok = false;
        problems.push(format!(
            "ledger journal mode is `{journal_mode}`, expected `wal`"
        ));
    }
    let schema_version = ledger
        .get_meta("schema_version")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".to_string());
    let sessions = ledger.list_sessions(10_000).unwrap_or_default();
    let mut total_events: i64 = 0;
    let mut chain_results = Vec::new();
    for session in &sessions {
        let status = ledger.verify_chain(&session.id)?;
        total_events += status.events;
        if !status.valid {
            ok = false;
            problems.push(format!(
                "session {} hash chain invalid: {}",
                status.session_id,
                status.error.as_deref().unwrap_or("unknown")
            ));
        }
        chain_results.push(status);
    }

    // Policy check: ./blackbox.yaml if present, otherwise the balanced preset.
    let cwd_yaml = resolve_workspace(None)?.join("blackbox.yaml");
    let (policy_source, policy_result) = if cwd_yaml.is_file() {
        (
            cwd_yaml.display().to_string(),
            PolicyConfig::from_yaml_file(&cwd_yaml).map_err(|e| e.to_string()),
        )
    } else {
        (
            "preset:balanced".to_string(),
            PolicyConfig::preset("balanced").map_err(|e| e.to_string()),
        )
    };
    let policy_hash = policy_result
        .as_ref()
        .ok()
        .and_then(|c| c.policy_hash().ok());
    if let Err(err) = &policy_result {
        ok = false;
        problems.push(format!("policy check failed ({}): {err}", policy_source));
    }

    let port_open = |port: u16| -> String {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => {
                drop(listener);
                "free".to_string()
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => "in_use".to_string(),
            Err(err) => format!("error: {err}"),
        }
    };
    let port_4242 = port_open(4242);

    // Egress audit (zero telemetry by default).
    let upstreams = Upstreams::from_env_and_overrides(&HashMap::new());
    let mut proxied = serde_json::Map::new();
    for provider in upstreams.providers() {
        if let Some(base) = upstreams.resolve(&provider) {
            proxied.insert(provider, serde_json::Value::String(base.to_string()));
        }
    }
    let cloud_configured = std::env::var("BBOX_CLOUD_URL")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
        && std::env::var("BBOX_CLOUD_TOKEN")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
    let telemetry_env_set = std::env::var("BBOX_TELEMETRY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let egress = serde_json::json!({
        "telemetry": false,
        "telemetry_endpoints": [],
        "telemetry_env_set": telemetry_env_set,
        "default_egress": [],
        "proxied_upstreams": proxied,
        "cloud_approvals": {
            "configured": cloud_configured,
            "opt_in_env": ["BBOX_CLOUD_URL", "BBOX_CLOUD_TOKEN"],
        },
        "local_bind": "127.0.0.1",
        "note": "The OSS binary makes zero outbound calls unless an agent sends traffic through a proxy route, or cloud approvals are explicitly enabled with BBOX_CLOUD_URL + BBOX_CLOUD_TOKEN."
    });

    let report = serde_json::json!({
        "ok": ok,
        "version": VERSION,
        "home": home.to_string_lossy(),
        "ledger": {
            "path": ledger.db_path().to_string_lossy(),
            "journal_mode": journal_mode,
            "schema_version": schema_version,
            "sessions": sessions.len(),
            "events": total_events,
        },
        "chain": {
            "verify_chain": args.verify_chain,
            "all_valid": chain_results.iter().all(|c| c.valid),
            "sessions": chain_results,
        },
        "policy": {
            "ok": policy_result.is_ok(),
            "source": policy_source,
            "hash": policy_hash,
        },
        "ports": { "4242": port_4242 },
        "egress": egress,
        "problems": problems,
    });

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(if ok { 0 } else { 1 });
    }

    println!("BLACKBOX doctor v{VERSION}");
    println!("[OK]   home: {}", home.display());
    println!(
        "[OK]   ledger: {} (sqlite {}, schema v{}, {} session(s), {} event(s))",
        ledger.db_path().display(),
        journal_mode,
        schema_version,
        sessions.len(),
        total_events
    );
    let valid_chains = chain_results.iter().filter(|c| c.valid).count();
    if ok || chain_results.iter().all(|c| c.valid) {
        println!(
            "[OK]   hash chains: {}/{} valid{}",
            valid_chains,
            chain_results.len(),
            chain_results
                .last()
                .map(|c| format!(" (latest head {})", short_hash(&c.head_hash)))
                .unwrap_or_default()
        );
    }
    if args.verify_chain {
        for status in &chain_results {
            println!(
                "       - {}: {} ({} events, head {}){}",
                status.session_id,
                if status.valid { "valid" } else { "INVALID" },
                status.events,
                short_hash(&status.head_hash),
                status
                    .error
                    .as_deref()
                    .map(|e| format!(" — {e}"))
                    .unwrap_or_default()
            );
        }
    }
    match &policy_result {
        Ok(config) => println!(
            "[OK]   policy: {} (profile: {}, rules: {}, hash: {})",
            policy_source,
            config.profile.as_deref().unwrap_or("custom"),
            config.rules.len(),
            policy_hash
                .as_deref()
                .map(short_hash)
                .unwrap_or_else(|| "-".to_string())
        ),
        Err(err) => println!("[FAIL] policy: {} — {err}", policy_source),
    }
    println!(
        "[OK]   local port 4242: {} (loopback only; 127.0.0.1)",
        if port_4242 == "free" {
            "free"
        } else {
            "in use (a local BLACKBOX server may be running)"
        }
    );
    println!(
        "[OK]   telemetry: DISABLED — zero analytics, zero update checks, zero crash reporting"
    );
    if args.audit_egress {
        println!("Egress audit:");
        println!("  outbound calls by default : 0 (local listener only)");
        println!("  telemetry endpoints       : none");
        println!("  local bind                : 127.0.0.1");
        println!("  proxied upstreams (only when an agent calls a proxy route):");
        for provider in upstreams.providers() {
            println!(
                "    - {:<10} -> {}",
                provider,
                upstreams.resolve(&provider).unwrap_or("-")
            );
        }
        if cloud_configured {
            println!("  cloud approvals           : ENABLED (opt-in via BBOX_CLOUD_URL + BBOX_CLOUD_TOKEN)");
        } else {
            println!("  cloud approvals           : disabled (opt-in via BBOX_CLOUD_URL + BBOX_CLOUD_TOKEN)");
        }
        if telemetry_env_set {
            println!("  note: BBOX_TELEMETRY is set in the environment but ignored — the OSS binary has no telemetry code path");
        }
    }
    for problem in &problems {
        println!("[FAIL] {problem}");
    }
    println!("Result: {}", if ok { "HEALTHY" } else { "PROBLEMS FOUND" });
    Ok(if ok { 0 } else { 1 })
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

pub fn run_export(args: ExportArgs) -> Result<i32> {
    let (_home, ledger) = open_default_ledger()?;
    let session = ledger.resolve_session(Some(&args.session))?;
    let stats = ledger.session_stats(&session.id)?;
    let body = serde_json::json!({
        "schema": "blackbox.session.v1",
        "generated_at_ms": now_ms(),
        "session": stats.session,
        "events_count": stats.events_count,
        "llm_calls": stats.llm_calls,
        "tool_calls": stats.tool_calls,
        "redacted_count": stats.redacted_count,
        "chain": stats.chain,
    });
    // `digest_basis` is the exact compact JSON string that `digest` covers.
    // Shipping it makes verification independent of cross-language JSON
    // number/ordering differences.
    let digest_basis = serde_json::to_string(&body)?;
    let digest = sha256_hex(digest_basis.as_bytes());
    let mut body = body;
    body["digest_basis"] = serde_json::Value::String(digest_basis);
    body["digest"] = serde_json::Value::String(digest);
    if args.include_events {
        let events = ledger.list_events(&session.id, None)?;
        // Canonical event digest: pipe-delimited fields, identical in any
        // language, so external verifiers never depend on float formatting.
        let mut canonical = String::new();
        for event in &events {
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
        let events_digest = sha256_hex(canonical.as_bytes());
        body["events_digest"] = serde_json::Value::String(events_digest);
        body["events"] = serde_json::to_value(events)?;
    }
    let text = serde_json::to_string_pretty(&body)?;
    match &args.out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(path, format!("{text}\n"))
                .with_context(|| format!("cannot write {}", path.display()))?;
            println!(
                "wrote {} (session {}, {} events, chain {}, digest {})",
                path.display(),
                session.id,
                stats.events_count,
                if stats.chain.valid {
                    "valid"
                } else {
                    "INVALID"
                },
                short_hash(body["digest"].as_str().unwrap_or(""))
            );
        }
        None => println!("{text}"),
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// approve
// ---------------------------------------------------------------------------

pub fn run_approve(args: ApproveArgs) -> Result<i32> {
    let selected = [args.allow_once, args.allow_session, args.deny]
        .iter()
        .filter(|v| **v)
        .count();
    if selected != 1 {
        bail!("choose exactly one of --allow-once, --allow-session, or --deny");
    }
    let decision = if args.allow_once {
        "allow_once"
    } else if args.allow_session {
        "allow_session"
    } else {
        "deny"
    };
    if args.halt && decision != "deny" {
        bail!("--halt can only be used with --deny");
    }
    let (_home, ledger) = open_default_ledger()?;
    let approval = ledger.decide_approval(&args.id, decision, &args.actor, args.halt)?;
    let session = ledger.get_session(&approval.session_id)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "approval": approval,
                "session_status": session.as_ref().map(|s| s.status.clone()),
            }))?
        );
    } else {
        println!(
            "Approval {} → {} ({}) by {}{}",
            approval.id,
            approval.status,
            approval.decision.as_deref().unwrap_or(decision),
            approval
                .decided_by
                .as_deref()
                .unwrap_or(args.actor.as_str()),
            if args.halt { "; session halted" } else { "" }
        );
        if let Some(session) = session {
            println!("Session {} status: {}", session.id, session.status);
        }
    }
    Ok(0)
}
