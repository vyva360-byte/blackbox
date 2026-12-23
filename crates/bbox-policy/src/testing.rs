// SPDX-License-Identifier: Apache-2.0
//! Fixture runner backing `bbox policy test --file <yaml> --fixture <json>`.

use std::path::{Path, PathBuf};

use bbox_core::PolicyAction;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::engine::{PolicyConfig, PolicyEngine};
use crate::PolicyError;

/// A fixture document listing tool calls and expected policy outcomes.
#[derive(Debug, Clone, Deserialize)]
pub struct Fixture {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub calls: Vec<FixtureCall>,
}

/// One fixture call.
#[derive(Debug, Clone, Deserialize)]
pub struct FixtureCall {
    pub tool_name: String,
    #[serde(default)]
    pub arguments: Value,
    pub expect: PolicyAction,
    #[serde(default)]
    pub expect_rule: Option<String>,
    #[serde(default)]
    pub expect_redactions: Option<usize>,
}

/// Result for one fixture call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureCallResult {
    pub index: usize,
    pub tool_name: String,
    pub expected: PolicyAction,
    pub actual: PolicyAction,
    pub expected_rule: Option<String>,
    pub actual_rule: Option<String>,
    pub redacted_count: usize,
    pub passed: bool,
    pub reason: String,
}

/// Summary report for a fixture run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureReport {
    pub fixture: String,
    pub passed: bool,
    pub total: usize,
    pub passed_count: usize,
    pub results: Vec<FixtureCallResult>,
}

/// Evaluate every call in a fixture against `config`.
///
/// The engine workspace is `fixture.workspace_root` when present, otherwise
/// `default_workspace` (normally the current directory). Every call must match
/// its expected decision, optional rule name and optional redaction count.
pub fn run_fixture(
    config: &PolicyConfig,
    fixture_json: &str,
    default_workspace: &Path,
) -> Result<FixtureReport, PolicyError> {
    let fixture: Fixture = serde_json::from_str(fixture_json)?;
    if fixture.calls.is_empty() {
        return Err(PolicyError::Invalid(
            "fixture contains no calls".to_string(),
        ));
    }
    let workspace = match fixture
        .workspace_root
        .as_deref()
        .map(str::trim)
        .filter(|root| !root.is_empty())
    {
        Some(root) => PathBuf::from(root),
        None => default_workspace.to_path_buf(),
    };
    let engine = PolicyEngine::new(config.clone(), workspace)?;
    let mut results = Vec::with_capacity(fixture.calls.len());
    let mut passed_count = 0usize;
    for (offset, call) in fixture.calls.iter().enumerate() {
        let evaluated = engine.evaluate_call_with_dlp(&call.tool_name, &call.arguments);
        let mut failures: Vec<String> = Vec::new();
        if evaluated.decision != call.expect {
            failures.push(format!(
                "expected decision `{}`, got `{}`",
                call.expect, evaluated.decision
            ));
        }
        if let Some(expected_rule) = &call.expect_rule {
            if evaluated.rule_name.as_deref() != Some(expected_rule.as_str()) {
                failures.push(format!(
                    "expected rule `{expected_rule}`, got `{}`",
                    evaluated.rule_name.as_deref().unwrap_or("<none>")
                ));
            }
        }
        if let Some(expected_redactions) = call.expect_redactions {
            if evaluated.redacted_count != expected_redactions {
                failures.push(format!(
                    "expected {expected_redactions} redactions, got {}",
                    evaluated.redacted_count
                ));
            }
        }
        let passed = failures.is_empty();
        if passed {
            passed_count += 1;
        }
        let reason = if passed {
            format!(
                "ok: {} (rule: {})",
                evaluated.decision,
                evaluated.rule_name.as_deref().unwrap_or("default allow")
            )
        } else {
            failures.join("; ")
        };
        results.push(FixtureCallResult {
            index: offset + 1,
            tool_name: call.tool_name.clone(),
            expected: call.expect,
            actual: evaluated.decision,
            expected_rule: call.expect_rule.clone(),
            actual_rule: evaluated.rule_name.clone(),
            redacted_count: evaluated.redacted_count,
            passed,
            reason,
        });
    }
    let total = results.len();
    Ok(FixtureReport {
        fixture: fixture.name.unwrap_or_else(|| "fixture".to_string()),
        passed: passed_count == total,
        total,
        passed_count,
        results,
    })
}
