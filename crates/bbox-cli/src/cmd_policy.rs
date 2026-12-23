// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use bbox_core::short_hash;
use bbox_policy::{run_fixture, PolicyConfig};

use crate::{PolicyArgs, PolicyCmd};

pub fn run(args: PolicyArgs) -> Result<i32> {
    match args.command {
        PolicyCmd::Init {
            profile,
            out,
            force,
        } => policy_init(&profile, &out, force),
        PolicyCmd::Validate { file } => policy_validate(&file),
        PolicyCmd::Test {
            file,
            fixture,
            workspace,
            json,
        } => policy_test(&file, &fixture, workspace, json),
    }
}

fn policy_init(profile: &str, out: &Path, force: bool) -> Result<i32> {
    let config = PolicyConfig::preset(profile).with_context(|| {
        format!("unknown profile `{profile}` (choose observe, balanced or strict)")
    })?;
    if out.exists() && !force {
        bail!(
            "`{}` already exists (pass --force to overwrite)",
            out.display()
        );
    }
    let yaml = config.to_yaml_string()?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(out, yaml)?;
    let hash = config.policy_hash()?;
    println!(
        "wrote {} (profile: {}, rules: {}, policy hash: {})",
        out.display(),
        profile.to_ascii_lowercase(),
        config.rules.len(),
        short_hash(&hash)
    );
    Ok(0)
}

fn policy_validate(file: &Path) -> Result<i32> {
    let config = PolicyConfig::from_yaml_file(file)
        .with_context(|| format!("invalid policy file `{}`", file.display()))?;
    let hash = config.policy_hash()?;
    println!(
        "OK: {} is a valid blackbox.yaml (profile: {}, rules: {}, budget: ${:.2}, policy hash: {})",
        file.display(),
        config.profile.as_deref().unwrap_or("custom"),
        config.rules.len(),
        config.budget.max_session_usd,
        short_hash(&hash)
    );
    Ok(0)
}

fn policy_test(file: &Path, fixture: &Path, workspace: Option<PathBuf>, json: bool) -> Result<i32> {
    let config = PolicyConfig::from_yaml_file(file)
        .with_context(|| format!("cannot load policy file `{}`", file.display()))?;
    let fixture_text = std::fs::read_to_string(fixture)
        .with_context(|| format!("cannot read fixture `{}`", fixture.display()))?;
    let default_ws = match workspace {
        Some(ws) => std::path::absolute(&ws)?,
        None => std::env::current_dir()?,
    };
    let report = run_fixture(&config, &fixture_text, &default_ws)
        .with_context(|| format!("cannot run fixture `{}`", fixture.display()))?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Policy: {}  Fixture: {}  Calls: {}",
            file.display(),
            report.fixture,
            report.total
        );
        for result in &report.results {
            let tag = if result.passed { "PASS" } else { "FAIL" };
            println!(
                "[{tag}] #{:<2} {:<14} expected={:<9} actual={:<9} rule={:<26} redactions={}  {}",
                result.index + 1,
                result.tool_name,
                result.expected.as_str(),
                result.actual.as_str(),
                result.actual_rule.as_deref().unwrap_or("-"),
                result.redacted_count,
                result.reason
            );
            if !result.passed {
                if let Some(expected_rule) = &result.expected_rule {
                    println!(
                        "       expected rule: {expected_rule}, actual rule: {}",
                        result.actual_rule.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        if report.passed {
            println!(
                "PASS: {}/{} calls matched `{}`",
                report.passed_count,
                report.total,
                file.display()
            );
        } else {
            println!(
                "FAIL: {}/{} calls matched `{}`",
                report.passed_count,
                report.total,
                file.display()
            );
        }
    }
    Ok(if report.passed { 0 } else { 1 })
}
