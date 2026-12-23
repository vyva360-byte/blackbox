// SPDX-License-Identifier: Apache-2.0
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use bbox_core::{ensure_home, gen_id, Ledger};
use bbox_policy::PolicyConfig;
use bbox_proxy::{ProxyState, RuntimeOptions};
use tokio::net::TcpListener;

/// Known 2026–2027 agent harnesses and their executable names.
pub const KNOWN_HARNESSES: [&str; 8] = [
    "opencode",
    "claude",
    "codex",
    "grok",
    "hermes",
    "openclaw",
    "deepseek-harness",
    "claude-code",
];

/// Format UNIX milliseconds as `YYYY-MM-DD HH:MM:SSZ` (UTC).
pub fn fmt_ts(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}Z")
}

/// Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

pub fn fmt_usd(value: f64) -> String {
    if value >= 1.0 {
        format!("${value:.2}")
    } else if value == 0.0 {
        "$0.00".to_string()
    } else {
        format!("${value:.4}")
    }
}

/// Load a policy spec (preset name or YAML path), apply an optional budget override and validate.
pub fn load_effective_policy(spec: &str, budget: Option<f64>) -> Result<(PolicyConfig, String)> {
    let (mut config, source) = PolicyConfig::load_spec(spec).with_context(|| {
        format!("cannot load policy `{spec}` (use observe, balanced, strict or a YAML path)")
    })?;
    if let Some(b) = budget {
        if !b.is_finite() || b < 0.0 {
            bail!("--budget must be a finite non-negative number");
        }
        config.budget.max_session_usd = b;
    }
    config.validate().context("policy validation failed")?;
    Ok((config, source))
}

/// Resolve an absolute workspace directory (must exist).
pub fn resolve_workspace(arg: Option<&Path>) -> Result<PathBuf> {
    let raw = match arg {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().context("cannot read current directory")?,
    };
    let abs =
        std::path::absolute(&raw).with_context(|| format!("cannot resolve {}", raw.display()))?;
    if !abs.is_dir() {
        bail!("workspace `{}` is not a directory", abs.display());
    }
    Ok(abs)
}

/// Classify the first command token as a known harness or a generic command.
pub fn detect_harness(command: &[String], session_name: Option<&str>) -> (String, Vec<String>) {
    let first = command.first().cloned().unwrap_or_default();
    let base = Path::new(&first)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let canonical = match base.as_str() {
        "claude-code" => Some("claude"),
        other if KNOWN_HARNESSES.contains(&other) => Some(other),
        _ => None,
    };
    let harness = match session_name {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => match canonical {
            Some(h) => h.to_string(),
            None => {
                if base.is_empty() {
                    "generic".to_string()
                } else {
                    base
                }
            }
        },
    };
    (harness, command.to_vec())
}

/// Build a `ProxyState` for the CLI, creating the session if needed.
pub fn build_state(
    home: &Path,
    workspace: &Path,
    session_id: Option<String>,
    harness: &str,
    config: PolicyConfig,
) -> Result<ProxyState> {
    let opts = RuntimeOptions {
        home: Some(home.to_path_buf()),
        workspace_root: workspace.to_path_buf(),
        session_id,
        harness: harness.to_string(),
        policy_config: Some(config),
        budget_override: None,
        upstream_overrides: HashMap::new(),
        approval_timeout: None,
    };
    ProxyState::new(opts).context("failed to initialize BLACKBOX runtime")
}

/// Bind a localhost listener, reporting the chosen port when `port == 0`.
pub async fn bind_local(host: &str, port: u16) -> Result<(TcpListener, u16)> {
    let listener = TcpListener::bind((host, port))
        .await
        .with_context(|| format!("cannot bind {host}:{port}"))?;
    let actual = listener.local_addr()?.port();
    Ok((listener, actual))
}

/// Short text preview for terminal output.
pub fn preview(text: &str, max_chars: usize) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .collect();
    if flat.chars().count() <= max_chars {
        flat
    } else {
        let mut out: String = flat.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

/// Open the ledger at the default home (creating the home directory if needed).
pub fn open_default_ledger() -> Result<(PathBuf, Ledger)> {
    let home = ensure_home()?;
    let ledger = Ledger::open(&home)?;
    Ok((home, ledger))
}

/// New session id helper.
pub fn new_session_id() -> String {
    gen_id("s")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_epoch_and_known_dates() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00Z");
        assert_eq!(fmt_ts(1_700_000_000_000), "2023-11-14 22:13:20Z");
        assert_eq!(fmt_ts(1_735_689_600_000), "2025-01-01 00:00:00Z");
    }

    #[test]
    fn harness_detection() {
        let (h, _) = detect_harness(&["opencode".into(), "run".into()], None);
        assert_eq!(h, "opencode");
        let (h, _) = detect_harness(&["claude-code".into()], None);
        assert_eq!(h, "claude");
        let (h, _) = detect_harness(&["/usr/bin/node".into(), "x.js".into()], None);
        assert_eq!(h, "node");
        let (h, _) = detect_harness(&["node".into()], Some("custom-label"));
        assert_eq!(h, "custom-label");
    }
}
