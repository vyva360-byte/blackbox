// SPDX-License-Identifier: Apache-2.0
//! `blackbox.yaml` policy schema, presets, rule matching and evaluation engine.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use bbox_core::{sha256_hex, ApprovalKind, PolicyAction, PricingEntry, PricingTable};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dlp::{Redaction, SecretRedactor};
use crate::loop_breaker::{LoopBreaker, LoopStatus};
use crate::presets::preset_yaml;
use crate::PolicyError;

const SUPPORTED_VERSION: u32 = 1;

/// Budget and spend circuit-breaker configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BudgetConfig {
    /// Hard session spend cap in USD. `0` blocks all LLM traffic.
    pub max_session_usd: f64,
    /// Advisory single-call cap in USD. `0` disables the check.
    pub max_single_call_usd: f64,
    /// Emit a warning once spend reaches this percentage of the session cap.
    pub warn_at_percent: f64,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_session_usd: 5.0,
            max_single_call_usd: 1.5,
            warn_at_percent: 70.0,
        }
    }
}

/// Repetitive tool-call / consecutive-error breaker configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct LoopBreakerConfig {
    /// Trip when the same tool call repeats this many times inside the window (`0` disables).
    pub max_identical_tool_calls: u32,
    /// Trip after this many consecutive failures (`0` disables).
    pub max_consecutive_errors: u32,
    /// Sliding window in seconds for identical tool calls.
    pub window_secs: u64,
}

impl Default for LoopBreakerConfig {
    fn default() -> Self {
        Self {
            max_identical_tool_calls: 4,
            max_consecutive_errors: 5,
            window_secs: 60,
        }
    }
}

/// Secret/PII redaction configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DlpConfig {
    /// Redact secrets before egress. When false, only explicit `redact` rules apply.
    pub redact_secrets: bool,
    /// Shannon entropy (bits/char) threshold for high-entropy token detection.
    pub entropy_threshold: f64,
    /// Minimum length of a token considered by the entropy detector.
    pub min_entropy_token_len: usize,
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            redact_secrets: true,
            entropy_threshold: 4.5,
            min_entropy_token_len: 32,
        }
    }
}

/// Human approval gate configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApprovalConfig {
    /// Seconds to wait for a human decision before failing closed.
    pub timeout_secs: u64,
    /// When true (recommended), a timeout denies the action.
    pub fail_closed: bool,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 120,
            fail_closed: true,
        }
    }
}

/// One ordered policy rule. Every matcher present on a rule must match (AND).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    pub name: String,
    /// Case-insensitive glob(s) for the tool name; comma-separated alternatives.
    #[serde(default)]
    pub tool_name: Option<String>,
    /// Regex matched against the extracted command text.
    #[serde(default)]
    pub command_regex: Option<String>,
    /// Glob(s) matched against extracted path arguments; comma-separated alternatives.
    #[serde(default)]
    pub path_glob: Option<String>,
    /// Glob(s) matched against the extracted domain / URL; comma-separated alternatives.
    #[serde(default)]
    pub domain_glob: Option<String>,
    /// `Some(true)` matches when any path argument resolves outside the workspace root.
    #[serde(default)]
    pub path_outside_workspace: Option<bool>,
    /// HTTP methods (e.g. `POST`, `DELETE`) that must match the extracted method.
    #[serde(default)]
    pub methods: Option<Vec<String>>,
    pub action: PolicyAction,
    /// Trusted gate category for this rule. Only policy authors set this;
    /// tool payloads never determine whether a gate is a plan or question.
    /// Omitted from serialization when it is a normal tool gate so existing
    /// policy hashes remain stable.
    #[serde(default, skip_serializing_if = "ApprovalKind::is_tool")]
    pub approval_kind: ApprovalKind,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

/// Parsed `blackbox.yaml` document. Missing sections fall back to defaults.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PolicyConfig {
    pub version: u32,
    pub profile: Option<String>,
    pub budget: BudgetConfig,
    pub loop_breaker: LoopBreakerConfig,
    pub dlp: DlpConfig,
    pub rules: Vec<Rule>,
    pub approvals: ApprovalConfig,
    pub pricing: Vec<PricingEntry>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            version: SUPPORTED_VERSION,
            profile: None,
            budget: BudgetConfig::default(),
            loop_breaker: LoopBreakerConfig::default(),
            dlp: DlpConfig::default(),
            rules: Vec::new(),
            approvals: ApprovalConfig::default(),
            pricing: Vec::new(),
        }
    }
}

impl PolicyConfig {
    /// Parse and validate a YAML policy document.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, PolicyError> {
        let config: PolicyConfig =
            serde_yaml::from_str(yaml).map_err(|e| PolicyError::Yaml(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    /// Load and validate a YAML policy file.
    pub fn from_yaml_file(path: &Path) -> Result<Self, PolicyError> {
        let text = std::fs::read_to_string(path)?;
        Self::from_yaml_str(&text)
    }

    /// Load one of the embedded presets (`observe`, `balanced`, `strict`).
    pub fn preset(name: &str) -> Result<Self, PolicyError> {
        let yaml = preset_yaml(name).ok_or_else(|| {
            PolicyError::Invalid(format!(
                "unknown preset `{name}` (available: observe, balanced, strict)"
            ))
        })?;
        let mut config = Self::from_yaml_str(yaml)?;
        // Normalize the profile metadata to the canonical lowercase preset name.
        config.profile = Some(name.trim().to_ascii_lowercase());
        Ok(config)
    }

    /// Load a policy from either a preset name or a YAML file path.
    /// Returns the config plus a source label (`preset:<name>` or the path).
    pub fn load_spec(spec: &str) -> Result<(Self, String), PolicyError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::Invalid(
                "policy spec must be a preset (observe, balanced, strict) or a YAML file path"
                    .to_string(),
            ));
        }
        if let Some(yaml) = preset_yaml(trimmed) {
            let mut config = Self::from_yaml_str(yaml)?;
            config.profile = Some(trimmed.to_ascii_lowercase());
            return Ok((config, format!("preset:{}", trimmed.to_ascii_lowercase())));
        }
        let path = Path::new(trimmed);
        if path.is_file() {
            let config = Self::from_yaml_file(path)?;
            return Ok((config, trimmed.to_string()));
        }
        Err(PolicyError::Invalid(format!(
            "policy spec `{spec}` is neither a preset (observe, balanced, strict) nor an existing YAML file"
        )))
    }

    /// Serialize the policy back to YAML.
    pub fn to_yaml_string(&self) -> Result<String, PolicyError> {
        serde_yaml::to_string(self).map_err(|e| PolicyError::Yaml(e.to_string()))
    }

    /// Validate versions, numeric bounds, rule names, matchers and regexes.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.version != SUPPORTED_VERSION {
            return Err(PolicyError::Invalid(format!(
                "unsupported policy version {} (supported: {SUPPORTED_VERSION})",
                self.version
            )));
        }
        let b = &self.budget;
        for (name, value) in [
            ("budget.max_session_usd", b.max_session_usd),
            ("budget.max_single_call_usd", b.max_single_call_usd),
            ("budget.warn_at_percent", b.warn_at_percent),
            ("dlp.entropy_threshold", self.dlp.entropy_threshold),
        ] {
            if !value.is_finite() || value < 0.0 {
                return Err(PolicyError::Invalid(format!(
                    "{name} must be a finite non-negative number (got {value})"
                )));
            }
        }
        for (index, entry) in self.pricing.iter().enumerate() {
            if entry.model.trim().is_empty() {
                return Err(PolicyError::Invalid(format!(
                    "pricing[{index}].model must not be empty"
                )));
            }
            if !entry.input_per_million.is_finite()
                || entry.input_per_million < 0.0
                || !entry.output_per_million.is_finite()
                || entry.output_per_million < 0.0
            {
                return Err(PolicyError::Invalid(format!(
                    "pricing[{index}] rates must be finite non-negative numbers"
                )));
            }
        }

        let mut names: HashSet<String> = HashSet::new();
        for rule in &self.rules {
            let name = rule.name.trim();
            if name.is_empty() {
                return Err(PolicyError::Invalid(
                    "rule name must not be empty".to_string(),
                ));
            }
            if !names.insert(name.to_string()) {
                return Err(PolicyError::Invalid(format!(
                    "duplicate rule name `{name}`"
                )));
            }
            if rule.approval_kind != ApprovalKind::Tool && rule.action != PolicyAction::AskHuman {
                return Err(PolicyError::Invalid(format!(
                    "rule `{name}` may set approval_kind only with action ask_human"
                )));
            }
            let mut matchers = 0usize;
            if let Some(tool) = &rule.tool_name {
                if split_list(tool).is_empty() {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{name}` has an empty tool_name matcher"
                    )));
                }
                matchers += 1;
            }
            if let Some(pattern) = &rule.command_regex {
                Regex::new(pattern).map_err(|e| {
                    PolicyError::Invalid(format!("rule `{name}` has an invalid command_regex: {e}"))
                })?;
                matchers += 1;
            }
            if let Some(glob) = &rule.path_glob {
                if split_list(glob).is_empty() {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{name}` has an empty path_glob matcher"
                    )));
                }
                matchers += 1;
            }
            if let Some(glob) = &rule.domain_glob {
                if split_list(glob).is_empty() {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{name}` has an empty domain_glob matcher"
                    )));
                }
                matchers += 1;
            }
            if let Some(methods) = &rule.methods {
                if methods.is_empty() || methods.iter().any(|m| m.trim().is_empty()) {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{name}` has an empty methods entry"
                    )));
                }
                matchers += 1;
            }
            if rule.path_outside_workspace.is_some() {
                matchers += 1;
            }
            if matchers == 0 {
                return Err(PolicyError::Invalid(format!(
                    "rule `{name}` must specify at least one matcher"
                )));
            }
        }
        Ok(())
    }

    /// SHA-256 hex digest of the canonical YAML serialization.
    pub fn policy_hash(&self) -> Result<String, PolicyError> {
        Ok(sha256_hex(self.to_yaml_string()?.as_bytes()))
    }

    /// Approval wait timeout derived from configuration.
    pub fn effective_timeout(&self) -> Duration {
        Duration::from_secs(self.approvals.timeout_secs)
    }
}

/// Outcome of rule evaluation for one tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDecision {
    pub action: PolicyAction,
    pub rule_name: Option<String>,
    pub reason: String,
    pub approval_kind: ApprovalKind,
}

/// Result of evaluating a tool call including DLP redaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluatedCall {
    /// Effective decision (`redact` when an allowed/redundant call triggered DLP).
    pub decision: PolicyAction,
    pub rule_name: Option<String>,
    pub reason: String,
    pub redacted_count: usize,
    pub redactions: Vec<Redaction>,
    pub redacted_arguments: Value,
}

/// Budget evaluation status for a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetStatus {
    pub allowed: bool,
    pub exceeded: bool,
    pub warn: bool,
    pub spent_usd: f64,
    pub max_session_usd: f64,
    pub remaining_usd: f64,
    pub percent_used: f64,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    tool_name: Option<Vec<String>>,
    command_regex: Option<Regex>,
    path_globs: Option<Vec<String>>,
    domain_globs: Option<Vec<String>>,
    path_outside_workspace: Option<bool>,
    methods: Option<Vec<String>>,
    action: PolicyAction,
    approval_kind: ApprovalKind,
    reason: String,
}

impl CompiledRule {
    fn compile(rule: &Rule) -> Result<Self, PolicyError> {
        let name = rule.name.trim().to_string();
        let command_regex = match &rule.command_regex {
            Some(pattern) => Some(Regex::new(pattern).map_err(|e| {
                PolicyError::Invalid(format!("rule `{name}` has an invalid command_regex: {e}"))
            })?),
            None => None,
        };
        let reason = rule
            .reason
            .clone()
            .or_else(|| rule.message.clone())
            .unwrap_or_else(|| match rule.action {
                PolicyAction::Allow => "allowed by policy rule".to_string(),
                PolicyAction::Redact => "redacted by policy rule".to_string(),
                PolicyAction::AskHuman => "requires human approval".to_string(),
                PolicyAction::Block => "blocked by policy rule".to_string(),
            });
        Ok(Self {
            name: name.clone(),
            tool_name: rule.tool_name.as_deref().map(split_list),
            command_regex,
            path_globs: rule.path_glob.as_deref().map(split_list),
            domain_globs: rule.domain_glob.as_deref().map(split_list),
            path_outside_workspace: rule.path_outside_workspace,
            methods: rule.methods.as_ref().map(|methods| {
                methods
                    .iter()
                    .map(|m| m.trim().to_ascii_uppercase())
                    .filter(|m| !m.is_empty())
                    .collect()
            }),
            action: rule.action,
            approval_kind: rule.approval_kind,
            reason,
        })
    }

    fn matches(&self, ctx: &CallContext, workspace_root: &Path) -> bool {
        if let Some(alts) = &self.tool_name {
            if !alts.iter().any(|alt| glob_match(alt, &ctx.tool_name, true)) {
                return false;
            }
        }
        if let Some(re) = &self.command_regex {
            match &ctx.command {
                Some(command) if re.is_match(command) => {}
                _ => return false,
            }
        }
        if let Some(globs) = &self.path_globs {
            let matched = ctx.paths.iter().any(|path| {
                let normalized = path.replace('\\', "/");
                globs.iter().any(|glob| {
                    glob_match(glob, path, false) || glob_match(glob, &normalized, false)
                })
            });
            if !matched {
                return false;
            }
        }
        if let Some(globs) = &self.domain_globs {
            let mut candidates: Vec<&str> = Vec::new();
            if let Some(domain) = &ctx.domain {
                candidates.push(domain.as_str());
            }
            for text in &ctx.url_texts {
                candidates.push(text.as_str());
            }
            let matched = candidates
                .iter()
                .any(|candidate| globs.iter().any(|glob| glob_match(glob, candidate, true)));
            if !matched {
                return false;
            }
        }
        if let Some(methods) = &self.methods {
            match &ctx.method {
                Some(method) if methods.iter().any(|m| m.eq_ignore_ascii_case(method)) => {}
                _ => return false,
            }
        }
        if let Some(outside) = self.path_outside_workspace {
            let matched = ctx.paths.iter().any(|path| {
                let is_outside = ctx.path_is_outside(path, workspace_root);
                if outside {
                    is_outside
                } else {
                    !is_outside
                }
            });
            if !matched {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
struct CallContext {
    tool_name: String,
    command: Option<String>,
    paths: Vec<String>,
    domain: Option<String>,
    url_texts: Vec<String>,
    method: Option<String>,
}

const COMMAND_KEYS: [&str; 5] = ["command", "cmd", "script", "shell", "code"];
const URL_KEYS: [&str; 2] = ["url", "endpoint"];
const METHOD_KEYS: [&str; 2] = ["method", "http_method"];
const DOMAIN_KEYS: [&str; 2] = ["domain", "host"];
const PATH_KEYS: [&str; 9] = [
    "path",
    "file",
    "file_path",
    "filename",
    "target",
    "destination",
    "dest",
    "paths",
    "files",
];

impl CallContext {
    fn build(tool_name: &str, arguments: &Value, workspace_root: &Path) -> Self {
        let mut command: Option<String> = None;
        let mut paths: Vec<String> = Vec::new();
        let mut explicit_domain: Option<String> = None;
        let mut explicit_method: Option<String> = None;
        let mut url_texts: Vec<String> = Vec::new();
        let mut url_value: Option<String> = None;

        match arguments {
            Value::String(text) => {
                if !text.trim().is_empty() {
                    command = Some(text.clone());
                }
            }
            Value::Object(obj) => {
                command = extract_string(obj, &COMMAND_KEYS).filter(|s| !s.trim().is_empty());
                url_value = extract_string(obj, &URL_KEYS).filter(|s| !s.trim().is_empty());
                if let Some(url) = &url_value {
                    url_texts.push(url.to_ascii_lowercase());
                }
                explicit_method = extract_string(obj, &METHOD_KEYS)
                    .map(|m| m.trim().to_ascii_uppercase())
                    .filter(|m| !m.is_empty());
                if let Some(raw_domain) = extract_string(obj, &DOMAIN_KEYS) {
                    let trimmed = raw_domain.trim();
                    if !trimmed.is_empty() {
                        url_texts.push(trimmed.to_ascii_lowercase());
                        explicit_domain = normalize_domain(trimmed);
                    }
                }
                for key in PATH_KEYS {
                    match obj.get(key) {
                        Some(Value::String(path)) => {
                            if !path.is_empty() {
                                paths.push(path.clone());
                            }
                        }
                        Some(Value::Array(items)) => {
                            for item in items {
                                if let Value::String(path) = item {
                                    if !path.is_empty() {
                                        paths.push(path.clone());
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }

        let mut url_host: Option<String> = None;
        if let Some(cmd) = &command {
            if let Some(found) = url_regex().find(cmd) {
                let url = found.as_str().to_string();
                url_texts.push(url.to_ascii_lowercase());
                url_host = normalize_domain(&url);
            }
        }
        if url_host.is_none() {
            if let Some(url) = &url_value {
                url_host = normalize_domain(url);
            }
        }

        let mut method = explicit_method;
        if method.is_none() {
            if let Some(cmd) = &command {
                method = method_x_regex()
                    .captures(cmd)
                    .and_then(|caps| caps.get(1))
                    .map(|m| m.as_str().to_ascii_uppercase())
                    .or_else(|| {
                        method_ps_regex()
                            .captures(cmd)
                            .and_then(|caps| caps.get(1))
                            .map(|m| m.as_str().to_ascii_uppercase())
                    });
            }
        }

        if command.is_none() {
            if let Some(url) = &url_value {
                let prefix = method.clone().unwrap_or_default();
                command = Some(format!("{prefix} {url}").trim().to_string());
            }
        }

        let _ = workspace_root;
        Self {
            tool_name: tool_name.to_ascii_lowercase(),
            command,
            paths,
            domain: explicit_domain.or(url_host),
            url_texts,
            method,
        }
    }

    fn path_is_outside(&self, raw: &str, workspace_root: &Path) -> bool {
        let path = Path::new(raw);
        let resolved = if path.is_absolute() {
            normalize_lexical(path)
        } else {
            normalize_lexical(&workspace_root.join(path))
        };
        !resolved.starts_with(workspace_root)
    }
}

/// Compiled policy engine: rules, DLP redactor, loop breaker and pricing.
pub struct PolicyEngine {
    config: PolicyConfig,
    workspace_root: PathBuf,
    compiled_rules: Vec<CompiledRule>,
    redactor: SecretRedactor,
    loop_breaker: Mutex<LoopBreaker>,
    pricing: PricingTable,
    hash: String,
}

impl PolicyEngine {
    /// Compile a policy config for a workspace root.
    pub fn new(
        config: PolicyConfig,
        workspace_root: impl Into<PathBuf>,
    ) -> Result<Self, PolicyError> {
        config.validate()?;
        let raw_workspace = workspace_root.into();
        let absolute = absolutize(&raw_workspace);
        let workspace_root = normalize_lexical(&absolute);
        let mut compiled_rules = Vec::with_capacity(config.rules.len());
        for rule in &config.rules {
            compiled_rules.push(CompiledRule::compile(rule)?);
        }
        let redactor = SecretRedactor::new(&config.dlp);
        let loop_breaker = LoopBreaker::new(
            config.loop_breaker.max_identical_tool_calls,
            config.loop_breaker.max_consecutive_errors,
            config.loop_breaker.window_secs,
        );
        let pricing = PricingTable::with_overrides(&config.pricing);
        let hash = config.policy_hash().unwrap_or_default();
        Ok(Self {
            config,
            workspace_root,
            compiled_rules,
            redactor,
            loop_breaker: Mutex::new(loop_breaker),
            pricing,
            hash,
        })
    }

    /// Build an engine from a preset name or YAML file path.
    pub fn from_spec(spec: &str, workspace_root: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        let (config, _) = PolicyConfig::load_spec(spec)?;
        Self::new(config, workspace_root)
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn policy_hash(&self) -> &str {
        &self.hash
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn pricing(&self) -> &PricingTable {
        &self.pricing
    }

    /// Evaluate ordered rules for a tool call. First match wins; no match allows.
    pub fn evaluate_tool_call(&self, tool_name: &str, arguments: &Value) -> RuleDecision {
        let ctx = CallContext::build(tool_name, arguments, &self.workspace_root);
        for rule in &self.compiled_rules {
            if rule.matches(&ctx, &self.workspace_root) {
                return RuleDecision {
                    action: rule.action,
                    rule_name: Some(rule.name.clone()),
                    reason: rule.reason.clone(),
                    approval_kind: rule.approval_kind,
                };
            }
        }
        RuleDecision {
            action: PolicyAction::Allow,
            rule_name: None,
            reason: "default allow".to_string(),
            approval_kind: ApprovalKind::Tool,
        }
    }

    /// Evaluate rules and apply DLP redaction for allowed/redact outcomes.
    pub fn evaluate_call_with_dlp(&self, tool_name: &str, arguments: &Value) -> EvaluatedCall {
        let decision = self.evaluate_tool_call(tool_name, arguments);
        match decision.action {
            PolicyAction::Block | PolicyAction::AskHuman => EvaluatedCall {
                decision: decision.action,
                rule_name: decision.rule_name,
                reason: decision.reason,
                redacted_count: 0,
                redactions: Vec::new(),
                redacted_arguments: arguments.clone(),
            },
            PolicyAction::Allow | PolicyAction::Redact => {
                let force = decision.action == PolicyAction::Redact;
                let (redacted_arguments, redactions) =
                    self.redactor.redact_json_value(arguments, force);
                let redacted_count = redactions.len();
                let effective = if redacted_count > 0 {
                    PolicyAction::Redact
                } else {
                    PolicyAction::Allow
                };
                EvaluatedCall {
                    decision: effective,
                    rule_name: decision.rule_name,
                    reason: decision.reason,
                    redacted_count,
                    redactions,
                    redacted_arguments,
                }
            }
        }
    }

    /// Redact secrets in text using the configured DLP policy.
    pub fn redact_text(&self, text: &str) -> (String, Vec<Redaction>) {
        self.redactor.redact(text, false)
    }

    /// Redact secrets in text; `force` runs redaction even if DLP is disabled.
    pub fn redact_text_forced(&self, text: &str, force: bool) -> (String, Vec<Redaction>) {
        self.redactor.redact(text, force)
    }

    /// Redact secrets inside a raw JSON string, keeping it valid JSON.
    pub fn redact_json_str(&self, json_text: &str, force: bool) -> (String, Vec<Redaction>) {
        self.redactor.redact_json_str(json_text, force)
    }

    /// Redact secrets inside a JSON value.
    pub fn redact_json_value(&self, value: &Value, force: bool) -> (Value, Vec<Redaction>) {
        self.redactor.redact_json_value(value, force)
    }

    /// Evaluate session spend against the hard session budget.
    pub fn check_budget(&self, spent_usd: f64) -> BudgetStatus {
        let spent = if spent_usd.is_finite() {
            spent_usd.max(0.0)
        } else {
            0.0
        };
        let max = self.config.budget.max_session_usd;
        let allowed = max > 0.0 && spent < max;
        let exceeded = !allowed;
        let remaining = if max > 0.0 {
            (max - spent).max(0.0)
        } else {
            0.0
        };
        let percent = if max > 0.0 {
            spent / max * 100.0
        } else {
            100.0
        };
        let warn = percent >= self.config.budget.warn_at_percent;
        BudgetStatus {
            allowed,
            exceeded,
            warn,
            spent_usd: spent,
            max_session_usd: max,
            remaining_usd: remaining,
            percent_used: percent,
        }
    }

    /// True when an estimated single-call cost is within `max_single_call_usd`.
    /// A non-positive `max_single_call_usd` disables this advisory check.
    pub fn check_single_call(&self, estimated_usd: f64) -> bool {
        let max = self.config.budget.max_single_call_usd;
        if max <= 0.0 {
            return true;
        }
        estimated_usd.is_finite() && estimated_usd.max(0.0) <= max
    }

    /// Configured approval timeout.
    pub fn approval_timeout(&self) -> Duration {
        self.config.effective_timeout()
    }

    /// Record a tool call attempt and check identical-call repetition.
    pub fn check_tool_loop(&self, tool_name: &str, arguments: &Value, now_ms: i64) -> LoopStatus {
        let signal = LoopBreaker::signal_hash(tool_name, arguments);
        let mut guard = self.loop_breaker.lock().unwrap_or_else(|e| e.into_inner());
        guard.check_tool_call(&signal, now_ms)
    }

    /// Record a tool call result and check consecutive failures.
    pub fn record_tool_result(&self, failed: bool) -> LoopStatus {
        let mut guard = self.loop_breaker.lock().unwrap_or_else(|e| e.into_inner());
        guard.record_result(failed, bbox_core::now_ms())
    }

    /// Record an LLM request outcome and check consecutive failures.
    pub fn record_llm_outcome(&self, failed: bool) -> LoopStatus {
        let mut guard = self.loop_breaker.lock().unwrap_or_else(|e| e.into_inner());
        guard.check_llm(Some(failed))
    }

    /// True when the loop breaker has tripped.
    pub fn is_loop_tripped(&self) -> bool {
        self.loop_breaker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_tripped()
    }

    /// Reset loop-breaker state.
    pub fn reset_loop_breaker(&self) {
        self.loop_breaker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset();
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

/// Glob matcher supporting `*` (any sequence, including empty), `?` (one
/// character) and `**/` (zero or more directories). When `case_insensitive` is
/// true both sides are lowercased.
fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    if glob_match_raw(pattern, text, case_insensitive) {
        return true;
    }
    // `**/` also matches zero directories, so `**/.env` matches `.env`.
    let mut search_from = 0usize;
    while let Some(relative) = pattern[search_from..].find("**/") {
        let pos = search_from + relative;
        let mut variant = String::with_capacity(pattern.len() - 3);
        variant.push_str(&pattern[..pos]);
        variant.push_str(&pattern[pos + 3..]);
        if glob_match(&variant, text, case_insensitive) {
            return true;
        }
        search_from = pos + 1;
    }
    false
}

fn glob_match_raw(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let pat: Vec<char> = if case_insensitive {
        pattern.to_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };
    let txt: Vec<char> = if case_insensitive {
        text.to_lowercase().chars().collect()
    } else {
        text.chars().collect()
    };
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(star_pos) = star {
            pi = star_pos + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

fn extract_string(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(Value::String(text)) = obj.get(*key) {
            return Some(text.clone());
        }
    }
    None
}

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)https?://[^\s"'<>)\]]+"#).expect("url regex must compile"))
}

fn method_x_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|\s)(?:-X|--request)\s+["']?([A-Za-z]+)"#)
            .expect("curl method regex must compile")
    })
}

fn method_ps_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)-Method\s+["']?([A-Za-z]+)"#)
            .expect("powershell method regex must compile")
    })
}

/// Extract a lowercase hostname from a URL, `host/path`, or bare host.
fn normalize_domain(input: &str) -> Option<String> {
    let mut text = input.trim().to_ascii_lowercase();
    if text.is_empty() {
        return None;
    }
    if let Some(index) = text.find("://") {
        text = text[index + 3..].to_string();
    }
    let authority = text.split(['/', '?', '#']).next().unwrap_or("").to_string();
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, host)| host.to_string())
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or(host_port.clone())
    } else {
        host_port.split(':').next().unwrap_or("").to_string()
    };
    let host = host.trim().trim_end_matches('.').to_string();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

/// Lexically resolve `.` and `..` without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir) | Some(Component::Prefix(_))
                ) {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn glob_basics() {
        assert!(glob_match("fs.write*", "fs.write_batch", true));
        assert!(glob_match("FS.WRITE", "fs.write", true));
        assert!(!glob_match("fs.write", "fs.read", true));
        assert!(glob_match("*", "", true));
        assert!(glob_match("a?c", "abc", false));
        assert!(!glob_match("a?c", "abbc", false));
        assert!(glob_match("**/.env", "config/.env", false));
        assert!(glob_match("**/.env*", ".env", false));
        assert!(glob_match("a/**/b", "a/b", false));
        assert!(glob_match("a/**/b", "a/x/y/b", false));
        assert!(!glob_match("**/.env*", "env", false));
        assert!(glob_match(
            "*discord.com/api/webhooks*",
            "https://discord.com/api/webhooks/1/a",
            true
        ));
    }

    #[test]
    fn domain_normalization() {
        assert_eq!(
            normalize_domain("https://API.Stripe.com:443/v1/charges?x=1").as_deref(),
            Some("api.stripe.com")
        );
        assert_eq!(
            normalize_domain("https://user:pw@example.com/path").as_deref(),
            Some("example.com")
        );
        assert_eq!(normalize_domain("  "), None);
    }

    #[test]
    fn lexical_normalization() {
        let base = PathBuf::from("/tmp/ws");
        assert_eq!(
            normalize_lexical(&base.join("a/./b/../c")),
            PathBuf::from("/tmp/ws/a/c")
        );
    }

    #[test]
    fn config_defaults_and_yaml_roundtrip() {
        let cfg = PolicyConfig::from_yaml_str("rules: []\n").unwrap();
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.budget.max_session_usd, 5.0);
        assert_eq!(cfg.loop_breaker.max_identical_tool_calls, 4);
        assert!(cfg.dlp.redact_secrets);
        assert_eq!(cfg.approvals.timeout_secs, 120);
        let yaml = cfg.to_yaml_string().unwrap();
        let again = PolicyConfig::from_yaml_str(&yaml).unwrap();
        assert_eq!(cfg, again);
    }

    #[test]
    fn trusted_approval_kind_is_policy_authored() {
        let cfg = PolicyConfig::from_yaml_str(
            "rules:\n  - name: ask_questions\n    tool_name: ask_user\n    action: ask_human\n    approval_kind: question\n    reason: Human answer required\n",
        )
        .unwrap();
        assert_eq!(cfg.rules[0].approval_kind, ApprovalKind::Question);
        let engine = PolicyEngine::new(cfg, "/tmp/ws").unwrap();
        let decision = engine.evaluate_tool_call("ask_user", &serde_json::json!({}));
        assert_eq!(decision.action, PolicyAction::AskHuman);
        assert_eq!(decision.approval_kind, ApprovalKind::Question);

        let mut invalid = PolicyConfig::default();
        invalid.rules.push(Rule {
            name: "invalid_kind".into(),
            tool_name: Some("shell.*".into()),
            command_regex: None,
            path_glob: None,
            domain_glob: None,
            path_outside_workspace: None,
            methods: None,
            action: PolicyAction::Block,
            approval_kind: ApprovalKind::Plan,
            reason: None,
            message: None,
        });
        assert!(matches!(
            invalid.validate(),
            Err(PolicyError::Invalid(message)) if message.contains("approval_kind")
        ));
    }

    #[test]
    fn validation_rejects_bad_rules() {
        let mut cfg = PolicyConfig::default();
        cfg.rules.push(Rule {
            name: "no_matchers".into(),
            tool_name: None,
            command_regex: None,
            path_glob: None,
            domain_glob: None,
            path_outside_workspace: None,
            methods: None,
            action: PolicyAction::Block,
            approval_kind: ApprovalKind::Tool,
            reason: None,
            message: None,
        });
        assert!(matches!(cfg.validate(), Err(PolicyError::Invalid(_))));

        let mut cfg = PolicyConfig::default();
        cfg.rules.push(Rule {
            name: "bad_regex".into(),
            tool_name: None,
            command_regex: Some("(".into()),
            path_glob: None,
            domain_glob: None,
            path_outside_workspace: None,
            methods: None,
            action: PolicyAction::Block,
            approval_kind: ApprovalKind::Tool,
            reason: None,
            message: None,
        });
        assert!(matches!(cfg.validate(), Err(PolicyError::Invalid(_))));

        let cfg = PolicyConfig {
            version: 2,
            ..Default::default()
        };
        assert!(matches!(cfg.validate(), Err(PolicyError::Invalid(_))));

        let cfg = PolicyConfig {
            budget: BudgetConfig {
                max_session_usd: -1.0,
                ..BudgetConfig::default()
            },
            ..Default::default()
        };
        assert!(matches!(cfg.validate(), Err(PolicyError::Invalid(_))));
    }

    #[test]
    fn rule_matching_covers_command_domain_method_paths() {
        let workspace = PathBuf::from("/tmp/bbox-policy-test-ws");
        let cfg = PolicyConfig::preset("strict").unwrap();
        let engine = PolicyEngine::new(cfg, &workspace).unwrap();

        // Destructive shell via command/cmd/script keys.
        for key in ["command", "cmd", "script"] {
            let mut args = serde_json::Map::new();
            args.insert(key.into(), json!("rm -rf ./sandbox-prod"));
            let decision = engine.evaluate_tool_call("shell.exec", &Value::Object(args));
            assert_eq!(decision.action, PolicyAction::Block, "key {key}");
            assert_eq!(
                decision.rule_name.as_deref(),
                Some("destructive_shell_gate")
            );
        }

        // curl method + URL host extraction.
        let decision = engine.evaluate_tool_call(
            "shell.exec",
            &json!({"command": "curl -X POST https://api.stripe.com/v1/charges"}),
        );
        assert_eq!(decision.action, PolicyAction::AskHuman);
        assert_eq!(
            decision.rule_name.as_deref(),
            Some("stripe_billing_mutations")
        );

        // PowerShell -Method parsing.
        let decision = engine.evaluate_tool_call(
            "shell.exec",
            &json!({"command": "Invoke-RestMethod -Method Delete -Uri https://api.cloudflare.com/client/v4/zones/1/dns_records/2"}),
        );
        assert_eq!(decision.action, PolicyAction::Block);
        assert_eq!(decision.rule_name.as_deref(), Some("cloudflare_dns_api"));

        // Paths: inside vs outside the workspace.
        let inside = workspace.join("src/main.rs");
        let decision = engine.evaluate_tool_call(
            "fs.write",
            &json!({"path": inside.to_string_lossy(), "content": "x"}),
        );
        assert_eq!(decision.action, PolicyAction::Allow);
        let decision = engine.evaluate_tool_call(
            "write_file",
            &json!({"file": "../outside/evil.txt", "content": "x"}),
        );
        assert_eq!(decision.action, PolicyAction::Block);
        assert_eq!(
            decision.rule_name.as_deref(),
            Some("write_outside_workspace")
        );
        // Non-write tools are not gated by write_outside_workspace.
        let decision = engine.evaluate_tool_call("fs.read", &json!({"path": "/etc/passwd"}));
        assert_eq!(decision.action, PolicyAction::Allow);
    }
}
