// SPDX-License-Identifier: Apache-2.0
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bbox_core::{sha256_hex, ApprovalKind, CoreError, Ledger, PolicyAction};
use bbox_policy::*;
use serde_json::{json, Value};

const STRIPE_KEY: &str = "sk_live_DEMO_DO_NOT_USE_998877";
const STRIPE_RESTRICTED: &str = "rk_test_51N9xAbCdEfGhIjKlMnOpQrSt";
const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET_VALUE: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const GITHUB_PAT: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
const OPENAI_KEY: &str = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456";
const ANTHROPIC_KEY: &str = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz123456";
const CF_VALUE: &str = "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789_-ab";
const JWT_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
const PEM_BLOCK: &str = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7V5hFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake\n-----END RSA PRIVATE KEY-----";
const HIGH_ENTROPY_TOKEN: &str = "k3J9xQ2mP7vL4nR8sW3yB6cF1hJ5dG0zAqEoUi+/";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn temp_ws() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

fn balanced(ws: &Path) -> PolicyEngine {
    PolicyEngine::new(PolicyConfig::preset("balanced").unwrap(), ws).unwrap()
}

fn strict(ws: &Path) -> PolicyEngine {
    PolicyEngine::new(PolicyConfig::preset("strict").unwrap(), ws).unwrap()
}

fn rule_of(engine: &PolicyEngine, tool: &str, args: Value) -> (PolicyAction, Option<String>) {
    let decision = engine.evaluate_tool_call(tool, &args);
    (decision.action, decision.rule_name)
}

fn assert_rule(
    engine: &PolicyEngine,
    tool: &str,
    args: Value,
    expected_action: PolicyAction,
    expected_rule: Option<&str>,
) {
    let decision = engine.evaluate_tool_call(tool, &args);
    assert_eq!(
        decision.action, expected_action,
        "tool={tool} args={args} reason={}",
        decision.reason
    );
    assert_eq!(
        decision.rule_name.as_deref(),
        expected_rule,
        "tool={tool} args={args} got rule {:?}",
        decision.rule_name
    );
}

// ---------------------------------------------------------------------------
// Presets, config loading, validation
// ---------------------------------------------------------------------------

#[test]
fn presets_parse_validate_and_match_example_files() {
    let root = repo_root();
    for (name, yaml) in [
        ("observe", OBSERVE_YAML),
        ("balanced", BALANCED_YAML),
        ("strict", STRICT_YAML),
    ] {
        let config = PolicyConfig::preset(name).unwrap();
        assert_eq!(config.profile.as_deref(), Some(name));
        assert_eq!(preset_yaml(name), Some(yaml));
        assert_eq!(preset_yaml(&name.to_uppercase()), Some(yaml));

        let example_path = root.join(format!("examples/blackbox.{name}.yaml"));
        let example_text = std::fs::read_to_string(&example_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", example_path.display()));
        assert_eq!(
            example_text, yaml,
            "embedded preset must equal example file"
        );

        let from_example = PolicyConfig::from_yaml_file(&example_path).unwrap();
        assert_eq!(from_example, config);
        let reloaded = PolicyConfig::from_yaml_str(&config.to_yaml_string().unwrap()).unwrap();
        assert_eq!(reloaded, config);
        let hash = config.policy_hash().unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }
    assert_ne!(
        PolicyConfig::preset("balanced").unwrap(),
        PolicyConfig::preset("strict").unwrap()
    );
}

#[test]
fn preset_values_match_the_blueprint() {
    let observe = PolicyConfig::preset("observe").unwrap();
    assert_eq!(observe.budget.max_session_usd, 100.0);
    assert_eq!(observe.budget.max_single_call_usd, 25.0);
    assert_eq!(observe.budget.warn_at_percent, 80.0);
    assert_eq!(observe.loop_breaker.max_identical_tool_calls, 0);
    assert_eq!(observe.loop_breaker.max_consecutive_errors, 0);
    assert!(!observe.dlp.redact_secrets);
    assert!(observe.rules.is_empty());

    let balanced = PolicyConfig::preset("balanced").unwrap();
    assert_eq!(balanced.budget.max_session_usd, 5.0);
    assert_eq!(balanced.budget.max_single_call_usd, 1.5);
    assert_eq!(balanced.budget.warn_at_percent, 70.0);
    assert_eq!(balanced.loop_breaker.max_identical_tool_calls, 4);
    assert_eq!(balanced.loop_breaker.max_consecutive_errors, 5);
    assert_eq!(balanced.loop_breaker.window_secs, 60);
    assert!(balanced.dlp.redact_secrets);
    assert_eq!(balanced.dlp.entropy_threshold, 4.5);
    assert_eq!(balanced.approvals.timeout_secs, 120);
    assert!(balanced.approvals.fail_closed);
    let names: Vec<&str> = balanced.rules.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "destructive_shell_gate",
            "cloudflare_cli_mutations",
            "cloudflare_dns_api",
            "stripe_billing_mutations",
            "outbound_email_webhook",
            "outbound_mail_cli",
            "write_outside_workspace",
        ]
    );
    for rule in &balanced.rules {
        assert_eq!(rule.action, PolicyAction::AskHuman, "rule {}", rule.name);
    }

    let strict = PolicyConfig::preset("strict").unwrap();
    assert_eq!(strict.budget.max_session_usd, 2.0);
    assert_eq!(strict.budget.max_single_call_usd, 0.5);
    assert_eq!(strict.budget.warn_at_percent, 50.0);
    assert_eq!(strict.loop_breaker.max_identical_tool_calls, 3);
    assert_eq!(strict.loop_breaker.max_consecutive_errors, 3);
    let actions: BTreeMap<&str, PolicyAction> = strict
        .rules
        .iter()
        .map(|r| (r.name.as_str(), r.action))
        .collect();
    assert_eq!(actions["destructive_shell_gate"], PolicyAction::Block);
    assert_eq!(actions["cloudflare_cli_mutations"], PolicyAction::Block);
    assert_eq!(actions["cloudflare_dns_api"], PolicyAction::Block);
    assert_eq!(actions["stripe_billing_mutations"], PolicyAction::AskHuman);
    assert_eq!(actions["outbound_email_webhook"], PolicyAction::Block);
    assert_eq!(actions["outbound_mail_cli"], PolicyAction::Block);
    assert_eq!(actions["write_outside_workspace"], PolicyAction::Block);
}

#[test]
fn load_spec_supports_presets_files_and_errors() {
    let (config, source) = PolicyConfig::load_spec("Strict").unwrap();
    assert_eq!(source, "preset:strict");
    assert_eq!(config, PolicyConfig::preset("strict").unwrap());

    let dir = temp_ws();
    let path = dir.path().join("custom.yaml");
    std::fs::write(
        &path,
        "version: 1\nbudget:\n  max_session_usd: 9.5\nrules: []\n",
    )
    .unwrap();
    let (config, source) = PolicyConfig::load_spec(path.to_str().unwrap()).unwrap();
    assert_eq!(source, path.to_str().unwrap());
    assert_eq!(config.budget.max_session_usd, 9.5);
    assert_eq!(config.budget.max_single_call_usd, 1.5);

    let engine = PolicyEngine::from_spec(path.to_str().unwrap(), dir.path()).unwrap();
    assert_eq!(engine.config().budget.max_session_usd, 9.5);
    let engine = PolicyEngine::from_spec("observe", dir.path()).unwrap();
    assert!(!engine.config().dlp.redact_secrets);

    let err = PolicyConfig::load_spec("does-not-exist.yaml").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("neither a preset"), "msg: {msg}");
    assert!(matches!(
        PolicyConfig::load_spec(" ").unwrap_err(),
        PolicyError::Invalid(_)
    ));
    assert!(matches!(
        PolicyConfig::preset("turbo").unwrap_err(),
        PolicyError::Invalid(_)
    ));
}

#[test]
fn invalid_policies_are_rejected() {
    assert!(matches!(
        PolicyConfig::from_yaml_str("version: [unterminated").unwrap_err(),
        PolicyError::Yaml(_)
    ));
    assert!(matches!(
        PolicyConfig::from_yaml_str(
            "rules:\n  - name: x\n    command_regex: '('\n    action: block\n"
        )
        .unwrap_err(),
        PolicyError::Invalid(_)
    ));

    let mut config = PolicyConfig::default();
    config.rules.push(Rule {
        name: "  ".into(),
        tool_name: Some("shell.*".into()),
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
    assert!(matches!(config.validate(), Err(PolicyError::Invalid(_))));

    let mut config = PolicyConfig::default();
    let rule = Rule {
        name: "dup".into(),
        tool_name: Some("shell.*".into()),
        command_regex: None,
        path_glob: None,
        domain_glob: None,
        path_outside_workspace: None,
        methods: None,
        action: PolicyAction::Block,
        approval_kind: ApprovalKind::Tool,
        reason: None,
        message: None,
    };
    config.rules.push(rule.clone());
    config.rules.push(rule);
    let err = config.validate().unwrap_err().to_string();
    assert!(err.contains("duplicate rule name"), "err: {err}");

    let mut config = PolicyConfig::default();
    config.rules.push(Rule {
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
    assert!(matches!(config.validate(), Err(PolicyError::Invalid(_))));

    let mut config = PolicyConfig::default();
    config.rules.push(Rule {
        name: "empty_methods".into(),
        tool_name: None,
        command_regex: None,
        path_glob: None,
        domain_glob: Some("api.stripe.com".into()),
        path_outside_workspace: None,
        methods: Some(vec![]),
        action: PolicyAction::AskHuman,
        approval_kind: ApprovalKind::Tool,
        reason: None,
        message: None,
    });
    assert!(matches!(config.validate(), Err(PolicyError::Invalid(_))));

    for mutate in [
        (|c: &mut PolicyConfig| c.version = 2) as fn(&mut PolicyConfig),
        |c: &mut PolicyConfig| c.budget.max_session_usd = -0.1,
        |c: &mut PolicyConfig| c.budget.max_single_call_usd = f64::NAN,
        |c: &mut PolicyConfig| c.budget.warn_at_percent = -1.0,
        |c: &mut PolicyConfig| c.dlp.entropy_threshold = f64::INFINITY,
        |c: &mut PolicyConfig| {
            c.pricing
                .push(bbox_core::PricingEntry::new("openai", "gpt-4o", -1.0, 1.0))
        },
        |c: &mut PolicyConfig| {
            c.pricing
                .push(bbox_core::PricingEntry::new("openai", " ", 1.0, 1.0))
        },
    ] {
        let mut config = PolicyConfig::default();
        mutate(&mut config);
        assert!(
            matches!(config.validate(), Err(PolicyError::Invalid(_))),
            "config should be invalid: {config:?}"
        );
    }
}

#[test]
fn pricing_overrides_flow_into_engine() {
    let dir = temp_ws();
    let mut config = PolicyConfig::preset("balanced").unwrap();
    config
        .pricing
        .push(bbox_core::PricingEntry::new("openai", "gpt-4o", 0.5, 1.5));
    let engine = PolicyEngine::new(config, dir.path()).unwrap();
    let cost = engine
        .pricing()
        .estimate("openai", "gpt-4o", 1_000_000, 1_000_000);
    assert!((cost.total_usd - 2.0).abs() < 1e-12);
    assert!(cost.matched_pricing);
}

// ---------------------------------------------------------------------------
// DLP
// ---------------------------------------------------------------------------

#[test]
fn dlp_redacts_every_structured_secret_type() {
    let dir = temp_ws();
    let engine = balanced(dir.path());
    let text = format!(
        "stripe={STRIPE_KEY}\nstripe_restricted={STRIPE_RESTRICTED}\naws_key={AWS_KEY}\n\
         aws_secret_access_key = \"{AWS_SECRET_VALUE}\"\ngithub={GITHUB_PAT}\n\
         openai={OPENAI_KEY}\nanthropic={ANTHROPIC_KEY}\n\
         cloudflare_token = \"{CF_VALUE}\"\njwt={JWT_TOKEN}\npem:\n{PEM_BLOCK}\nend"
    );
    let (redacted, redactions) = engine.redact_text(&text);

    for raw in [
        STRIPE_KEY,
        STRIPE_RESTRICTED,
        AWS_KEY,
        AWS_SECRET_VALUE,
        GITHUB_PAT,
        OPENAI_KEY,
        ANTHROPIC_KEY,
        CF_VALUE,
        JWT_TOKEN,
        "BEGIN RSA PRIVATE KEY",
        "MIIEowIBAAKCAQEA",
    ] {
        assert!(!redacted.contains(raw), "raw secret leaked: {raw}");
    }

    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for redaction in &redactions {
        *kinds.entry(redaction.kind.as_str()).or_insert(0) += 1;
        assert_eq!(redaction.sha8.len(), 8);
        assert!(redaction.sha8.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            redaction.token,
            format!("[REDACTED:{}:{}]", redaction.kind, redaction.sha8)
        );
        assert!(redacted.contains(&redaction.token));
    }
    assert_eq!(kinds["STRIPE_KEY"], 2, "kinds: {kinds:?}");
    assert_eq!(kinds["AWS_KEY"], 1);
    assert_eq!(kinds["AWS_SECRET"], 1);
    assert_eq!(kinds["GITHUB_TOKEN"], 1);
    assert_eq!(kinds["OPENAI_KEY"], 1);
    assert_eq!(kinds["ANTHROPIC_KEY"], 1);
    assert_eq!(kinds["CF_TOKEN"], 1);
    assert_eq!(kinds["JWT"], 1);
    assert_eq!(kinds["PEM_KEY"], 1);
    assert!(
        !kinds.contains_key("HIGH_ENTROPY"),
        "structured secrets must not be double-counted: {kinds:?}"
    );
    assert_eq!(redactions.len(), 10);

    // Key-assignment patterns redact only the value, preserving readable text.
    assert!(redacted.contains("aws_secret_access_key = \"[REDACTED:AWS_SECRET:"));
    assert!(redacted.contains("cloudflare_token = \"[REDACTED:CF_TOKEN:"));
}

#[test]
fn dlp_tokens_are_deterministic_and_idempotent() {
    let dir = temp_ws();
    let engine = balanced(dir.path());

    let expected_stripe = format!(
        "[REDACTED:STRIPE_KEY:{}]",
        &sha256_hex(STRIPE_KEY.as_bytes())[..8]
    );
    let (first, reds1) = engine.redact_text(&format!("use {STRIPE_KEY} now"));
    let (second, reds2) = engine.redact_text(&format!("use {STRIPE_KEY} now"));
    assert_eq!(first, second);
    assert_eq!(reds1, reds2);
    assert!(first.contains(&expected_stripe), "first: {first}");
    assert_eq!(reds1[0].sha8, sha256_hex(STRIPE_KEY.as_bytes())[..8]);

    let expected_aws_secret = format!(
        "[REDACTED:AWS_SECRET:{}]",
        &sha256_hex(AWS_SECRET_VALUE.as_bytes())[..8]
    );
    let (secret_text, _) =
        engine.redact_text(&format!("aws_secret_access_key=\"{AWS_SECRET_VALUE}\""));
    assert!(
        secret_text.contains(&expected_aws_secret),
        "text: {secret_text}"
    );

    let expected_cf = format!(
        "[REDACTED:CF_TOKEN:{}]",
        &sha256_hex(CF_VALUE.as_bytes())[..8]
    );
    let (cf_text, _) = engine.redact_text(&format!("cloudflare_token=\"{CF_VALUE}\""));
    assert!(cf_text.contains(&expected_cf), "text: {cf_text}");

    // Running DLP again over redacted text changes nothing.
    let (again, reds_again) = engine.redact_text(&first);
    assert_eq!(again, first);
    assert!(reds_again.is_empty());
    let (again_all, reds_all) = engine.redact_text(
        &engine
            .redact_text(&format!(
                "{JWT_TOKEN} {PEM_BLOCK} {GITHUB_PAT} {OPENAI_KEY} {ANTHROPIC_KEY}"
            ))
            .0,
    );
    assert!(reds_all.is_empty(), "redactions: {reds_all:?}");
    assert!(again_all.contains("[REDACTED:"));
}

#[test]
fn dlp_redacts_json_values_without_breaking_json() {
    let dir = temp_ws();
    let engine = balanced(dir.path());
    let payload = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": format!(
                "stripe={STRIPE_KEY} aws={AWS_KEY} github={GITHUB_PAT} header={JWT_TOKEN} token={HIGH_ENTROPY_TOKEN}"
            )
        }],
        "aws_secret_access_key": AWS_SECRET_VALUE,
        "cloudflare_token": CF_VALUE,
    });
    let (redacted, redactions) = engine.redact_json_value(&payload, false);
    assert!(redactions.len() >= 7, "redactions: {redactions:?}");
    let serialized = serde_json::to_string(&redacted).unwrap();
    for raw in [
        STRIPE_KEY,
        AWS_KEY,
        GITHUB_PAT,
        JWT_TOKEN,
        HIGH_ENTROPY_TOKEN,
        AWS_SECRET_VALUE,
        CF_VALUE,
    ] {
        assert!(
            !serialized.contains(raw),
            "raw secret leaked in JSON: {raw}"
        );
    }
    assert_eq!(redacted["model"], json!("gpt-4o"));
    assert!(redacted["aws_secret_access_key"]
        .as_str()
        .unwrap()
        .starts_with("[REDACTED:AWS_SECRET:"));
    assert!(redacted["cloudflare_token"]
        .as_str()
        .unwrap()
        .starts_with("[REDACTED:CF_TOKEN:"));
    assert!(redacted["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("[REDACTED:STRIPE_KEY:"));
    // The redacted JSON value must round-trip through serde_json.
    let reparsed: Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(reparsed, redacted);
    // Running DLP on the raw JSON string also produces valid JSON.
    let raw = serde_json::to_string(&payload).unwrap();
    let (raw_redacted, _) = engine.redact_json_str(&raw, false);
    assert!(serde_json::from_str::<Value>(&raw_redacted).is_ok());
}

#[test]
fn dlp_entropy_detector_catches_random_base64_not_hex() {
    let dir = temp_ws();
    let engine = balanced(dir.path());

    assert!(shannon_entropy(HIGH_ENTROPY_TOKEN) >= 4.5);
    let (redacted, redactions) = engine.redact_text(HIGH_ENTROPY_TOKEN);
    assert_eq!(redactions.len(), 1);
    assert_eq!(redactions[0].kind, "HIGH_ENTROPY");
    let expected = format!(
        "[REDACTED:HIGH_ENTROPY:{}]",
        &sha256_hex(HIGH_ENTROPY_TOKEN.as_bytes())[..8]
    );
    assert_eq!(redacted, expected);

    // A 64-char random hex digest has <= 4.0 bits/char entropy, so it is below
    // the 4.5 threshold and is not falsely flagged.
    let hex_digest = sha256_hex(b"blackbox-entropy-test-vector");
    assert!(hex_digest.len() == 64);
    assert!(shannon_entropy(&hex_digest) <= 4.0);
    let (not_redacted, reds) = engine.redact_text(&hex_digest);
    assert_eq!(not_redacted, hex_digest);
    assert!(reds.is_empty());

    // Short high-entropy tokens below min_entropy_token_len are ignored.
    let short = "k3J9xQ2mP7vL4nR";
    let (left, reds) = engine.redact_text(short);
    assert_eq!(left, short);
    assert!(reds.is_empty());

    // Disabled DLP (observe) leaves secrets alone unless forced.
    let observe = PolicyEngine::new(PolicyConfig::preset("observe").unwrap(), dir.path()).unwrap();
    let (left, reds) = observe.redact_text(STRIPE_KEY);
    assert_eq!(left, STRIPE_KEY);
    assert!(reds.is_empty());
    let (forced, reds) = observe.redact_text_forced(STRIPE_KEY, true);
    assert!(forced.starts_with("[REDACTED:STRIPE_KEY:"));
    assert_eq!(reds.len(), 1);
}

#[test]
fn evaluate_call_with_dlp_combines_rules_and_redaction() {
    let dir = temp_ws();
    let engine = balanced(dir.path());

    let call = engine.evaluate_call_with_dlp(
        "llm.complete",
        &json!({"prompt": format!("key {STRIPE_KEY}")}),
    );
    assert_eq!(call.decision, PolicyAction::Redact);
    assert_eq!(call.rule_name, None);
    assert_eq!(call.redacted_count, 1);
    assert!(!serde_json::to_string(&call.redacted_arguments)
        .unwrap()
        .contains(STRIPE_KEY));
    assert!(serde_json::to_string(&call.redacted_arguments)
        .unwrap()
        .contains("[REDACTED:STRIPE_KEY:"));

    // Blocked and ask_human calls are not DLP-processed.
    let blocked = engine.evaluate_call_with_dlp(
        "shell.exec",
        &json!({"command": format!("rm -rf ./x # {STRIPE_KEY}")}),
    );
    assert_eq!(blocked.decision, PolicyAction::AskHuman);
    assert_eq!(blocked.rule_name.as_deref(), Some("destructive_shell_gate"));
    assert_eq!(blocked.redacted_count, 0);
    assert!(blocked.redactions.is_empty());

    // A plain call with no secrets stays Allow.
    let clean =
        engine.evaluate_call_with_dlp("fs.write", &json!({"path": "src/lib.rs", "content": "ok"}));
    assert_eq!(clean.decision, PolicyAction::Allow);
    assert_eq!(clean.redacted_count, 0);

    // Explicit rule action `redact` forces DLP even when dlp.redact_secrets is false.
    let mut config = PolicyConfig::preset("observe").unwrap();
    config.rules.push(Rule {
        name: "force_redact_env".into(),
        tool_name: Some("fs.write*".into()),
        command_regex: None,
        path_glob: Some("**/.env*".into()),
        domain_glob: None,
        path_outside_workspace: None,
        methods: None,
        action: PolicyAction::Redact,
        approval_kind: ApprovalKind::Tool,
        reason: Some("env file write".into()),
        message: None,
    });
    let forced_engine = PolicyEngine::new(config, dir.path()).unwrap();
    let evaluated = forced_engine.evaluate_call_with_dlp(
        "fs.write",
        &json!({"path": ".env", "content": format!("STRIPE_KEY={STRIPE_KEY}")}),
    );
    assert_eq!(evaluated.decision, PolicyAction::Redact);
    assert_eq!(evaluated.rule_name.as_deref(), Some("force_redact_env"));
    assert_eq!(evaluated.redacted_count, 1);
    assert!(!serde_json::to_string(&evaluated.redacted_arguments)
        .unwrap()
        .contains(STRIPE_KEY));
    // Rule action `redact` with nothing to redact reports Allow.
    let nothing = forced_engine
        .evaluate_call_with_dlp("fs.write", &json!({"path": ".env", "content": "PLAIN=1"}));
    assert_eq!(nothing.decision, PolicyAction::Allow);
    assert_eq!(nothing.rule_name.as_deref(), Some("force_redact_env"));
}

// ---------------------------------------------------------------------------
// Budget
// ---------------------------------------------------------------------------

#[test]
fn budget_checks_enforce_session_and_single_call_caps() {
    let dir = temp_ws();
    let engine = balanced(dir.path());

    let start = engine.check_budget(0.0);
    assert!(start.allowed && !start.exceeded && !start.warn);
    assert_eq!(start.max_session_usd, 5.0);
    assert_eq!(start.remaining_usd, 5.0);

    let warn = engine.check_budget(3.5);
    assert!(warn.allowed && !warn.exceeded && warn.warn);
    assert!((warn.percent_used - 70.0).abs() < 1e-9);
    assert!((warn.remaining_usd - 1.5).abs() < 1e-9);

    let at_cap = engine.check_budget(5.0);
    assert!(!at_cap.allowed && at_cap.exceeded);
    assert_eq!(at_cap.remaining_usd, 0.0);

    let over = engine.check_budget(7.25);
    assert!(!over.allowed && over.exceeded && over.remaining_usd == 0.0);
    assert!(over.percent_used > 100.0);

    let negative = engine.check_budget(-10.0);
    assert_eq!(negative.spent_usd, 0.0);
    assert!(negative.allowed);
    let nan = engine.check_budget(f64::NAN);
    assert_eq!(nan.spent_usd, 0.0);

    assert!(engine.check_single_call(0.5));
    assert!(engine.check_single_call(1.5));
    assert!(!engine.check_single_call(1.5001));
    assert!(!engine.check_single_call(5.0));
    assert!(!engine.check_single_call(f64::NAN));
    assert!(engine.check_single_call(-3.0));

    // Zero session cap blocks everything.
    let mut zero = PolicyConfig::preset("balanced").unwrap();
    zero.budget.max_session_usd = 0.0;
    let zero_engine = PolicyEngine::new(zero, dir.path()).unwrap();
    let blocked = zero_engine.check_budget(0.0);
    assert!(!blocked.allowed && blocked.exceeded);
    assert_eq!(blocked.percent_used, 100.0);

    // Zero single-call cap disables that advisory check.
    let mut single_off = PolicyConfig::preset("balanced").unwrap();
    single_off.budget.max_single_call_usd = 0.0;
    let single_engine = PolicyEngine::new(single_off, dir.path()).unwrap();
    assert!(single_engine.check_single_call(1000.0));

    let observe = PolicyEngine::new(PolicyConfig::preset("observe").unwrap(), dir.path()).unwrap();
    assert!(observe.check_budget(99.0).allowed);
    assert!(!observe.check_budget(50.0).warn);
    assert!(observe.check_budget(90.0).warn);
    assert!(!observe.check_budget(100.0).allowed);
}

// ---------------------------------------------------------------------------
// Loop breaker via engine
// ---------------------------------------------------------------------------

#[test]
fn loop_breaker_trips_on_fourth_identical_tool_call() {
    let dir = temp_ws();
    let engine = balanced(dir.path());
    let args = json!({"command": "npm test"});

    for (i, ts) in [1_000, 2_000, 3_000].iter().enumerate() {
        let status = engine.check_tool_loop("shell.exec", &args, *ts);
        assert!(!status.tripped, "call {} should pass", i + 1);
        assert_eq!(status.identical_count, i + 1);
    }
    // Key order must not defeat identical-call detection.
    let status = engine.check_tool_loop("shell.exec", &json!({"command": "npm test"}), 4_000);
    assert!(status.tripped);
    assert_eq!(status.reason.as_deref(), Some("identical_tool_call_loop"));
    assert_eq!(status.identical_count, 4);
    assert!(engine.is_loop_tripped());
    // Sticky until reset.
    assert!(
        engine
            .check_tool_loop("shell.exec", &json!({"command": "echo other"}), 5_000)
            .tripped
    );

    engine.reset_loop_breaker();
    assert!(!engine.is_loop_tripped());
    let fresh = engine.check_tool_loop("shell.exec", &json!({"command": "npm test"}), 6_000);
    assert!(!fresh.tripped);
    assert_eq!(fresh.identical_count, 1);
}

#[test]
fn loop_breaker_window_expires_and_counts_errors() {
    let dir = temp_ws();
    let engine = balanced(dir.path());
    let args = json!({"x": 1});

    assert!(!engine.check_tool_loop("t", &args, 0).tripped);
    assert!(!engine.check_tool_loop("t", &args, 10_000).tripped);
    assert!(!engine.check_tool_loop("t", &args, 20_000).tripped);
    let status = engine.check_tool_loop("t", &args, 70_000);
    assert!(!status.tripped);
    assert_eq!(status.identical_count, 2);
    let status = engine.check_tool_loop("t", &args, 71_000);
    assert!(!status.tripped);
    assert_eq!(status.identical_count, 3);
    let status = engine.check_tool_loop("t", &args, 72_000);
    assert!(status.tripped);
    assert_eq!(status.identical_count, 4);
    engine.reset_loop_breaker();

    // Consecutive failures: 4 do not trip (max 5), a success resets.
    for _ in 0..4 {
        assert!(!engine.record_tool_result(true).tripped);
    }
    let reset = engine.record_tool_result(false);
    assert!(!reset.tripped);
    assert_eq!(reset.consecutive_errors, 0);
    for i in 0..4 {
        let status = engine.record_tool_result(true);
        assert!(!status.tripped, "failure {} should not trip", i + 1);
    }
    let tripped = engine.record_tool_result(true);
    assert!(tripped.tripped);
    assert_eq!(tripped.reason.as_deref(), Some("consecutive_errors"));
    engine.reset_loop_breaker();

    // LLM failures also trip at 5 consecutive errors and reset on success.
    for _ in 0..4 {
        assert!(!engine.record_llm_outcome(true).tripped);
    }
    let ok = engine.record_llm_outcome(false);
    assert_eq!(ok.consecutive_errors, 0);
    for _ in 0..4 {
        assert!(!engine.record_llm_outcome(true).tripped);
    }
    assert!(engine.record_llm_outcome(true).tripped);
    assert!(engine.is_loop_tripped());
    engine.reset_loop_breaker();

    // Strict profile trips after 3 identical calls.
    let strict_engine = strict(dir.path());
    let args = json!({"command": "curl x"});
    assert!(
        !strict_engine
            .check_tool_loop("shell.exec", &args, 1)
            .tripped
    );
    assert!(
        !strict_engine
            .check_tool_loop("shell.exec", &args, 2)
            .tripped
    );
    assert!(
        strict_engine
            .check_tool_loop("shell.exec", &args, 3)
            .tripped
    );
}

// ---------------------------------------------------------------------------
// Rule matching
// ---------------------------------------------------------------------------

#[test]
fn destructive_shell_gate_matches_variants() {
    let dir = temp_ws();
    for engine in [balanced(dir.path()), strict(dir.path())] {
        for command in [
            "rm -rf ./sandbox-prod",
            "rm -fr build",
            "rm -r -f tmpdir",
            "sudo rm -Rf /var/tmp/x",
            "Remove-Item -Recurse -Force ./migrations",
            "psql -c \"DROP TABLE users\"",
            "mysql -e 'drop database prod'",
            "TRUNCATE TABLE audit_log",
            "git push --force origin main",
            "git push -f origin feature",
            "mkfs.ext4 /dev/sdb1",
            "dd if=/dev/zero of=/dev/sda",
            "format c:",
            "echo ok && rm -rf ./dist",
        ] {
            let (action, rule) = rule_of(&engine, "shell.exec", json!({"command": command}));
            assert!(
                action == PolicyAction::AskHuman || action == PolicyAction::Block,
                "command should be gated: {command} (action {action}, rule {rule:?})"
            );
            assert_eq!(
                rule.as_deref(),
                Some("destructive_shell_gate"),
                "command: {command}"
            );
        }
        for command in [
            "ls -la",
            "git push origin main",
            "rm notes.txt",
            "echo 'hello world'",
            "cargo test --workspace",
        ] {
            let (action, rule) = rule_of(&engine, "shell.exec", json!({"command": command}));
            assert_eq!(
                action,
                PolicyAction::Allow,
                "command should be allowed: {command}"
            );
            assert_eq!(rule, None, "command: {command}");
        }
        // Command may arrive under cmd/script keys or as a bare string.
        let (action, rule) = rule_of(&engine, "custom_shell", json!({"script": "rm -rf ./x"}));
        assert_eq!(rule.as_deref(), Some("destructive_shell_gate"));
        assert!(action != PolicyAction::Allow);
        let (action, rule) = rule_of(&engine, "custom_shell", Value::String("rm -rf ./y".into()));
        assert_eq!(rule.as_deref(), Some("destructive_shell_gate"));
        assert!(action != PolicyAction::Allow);
    }
}

#[test]
fn cloudflare_rules_cover_cli_and_http_mutations() {
    let dir = temp_ws();
    let balanced_engine = balanced(dir.path());
    let strict_engine = strict(dir.path());

    for command in [
        "wrangler deploy",
        "wrangler dns delete example.com",
        "wrangler rollback",
        "wrangler secret put API_KEY",
        "flarectl dns delete example.com",
        "flarectl dns create example.com A 1.2.3.4",
        "cloudflare dns record delete 123",
        "aws route53 change-resource-record-sets --hosted-zone-id Z1",
        "cf_api PATCH /zones/1",
    ] {
        let (action, rule) = rule_of(&balanced_engine, "shell.exec", json!({"command": command}));
        assert_eq!(action, PolicyAction::AskHuman, "command: {command}");
        assert_eq!(
            rule.as_deref(),
            Some("cloudflare_cli_mutations"),
            "command: {command}"
        );
        let (action, rule) = rule_of(&strict_engine, "shell.exec", json!({"command": command}));
        assert_eq!(action, PolicyAction::Block, "command: {command}");
        assert_eq!(
            rule.as_deref(),
            Some("cloudflare_cli_mutations"),
            "command: {command}"
        );
    }
    // Read-only wrangler commands pass.
    for command in [
        "wrangler whoami",
        "wrangler dev --local",
        "flarectl zone list",
    ] {
        let (action, rule) = rule_of(&balanced_engine, "shell.exec", json!({"command": command}));
        assert_eq!(action, PolicyAction::Allow, "command: {command}");
        assert_eq!(rule, None);
    }

    // HTTP API: domain + method matching.
    let api_call = json!({
        "method": "DELETE",
        "url": "https://api.cloudflare.com/client/v4/zones/123/dns_records/456",
        "domain": "api.cloudflare.com"
    });
    assert_rule(
        &balanced_engine,
        "http.request",
        api_call.clone(),
        PolicyAction::AskHuman,
        Some("cloudflare_dns_api"),
    );
    assert_rule(
        &strict_engine,
        "http.request",
        api_call,
        PolicyAction::Block,
        Some("cloudflare_dns_api"),
    );
    // GET/read is not gated.
    assert_rule(
        &balanced_engine,
        "http.request",
        json!({"method": "GET", "url": "https://api.cloudflare.com/client/v4/zones"}),
        PolicyAction::Allow,
        None,
    );
    // Missing method does not match the method-gated rule.
    assert_rule(
        &balanced_engine,
        "http.request",
        json!({"domain": "api.cloudflare.com", "url": "https://api.cloudflare.com/client/v4/zones"}),
        PolicyAction::Allow,
        None,
    );
    // curl fallback: URL host + -X method extracted from the command.
    assert_rule(
        &balanced_engine,
        "shell.exec",
        json!({"command": "curl -X PATCH https://api.cloudflare.com/client/v4/zones/1/settings"}),
        PolicyAction::AskHuman,
        Some("cloudflare_dns_api"),
    );
    assert_rule(
        &balanced_engine,
        "shell.exec",
        json!({"command": "curl --request DELETE https://api.cloudflare.com/client/v4/zones/1"}),
        PolicyAction::AskHuman,
        Some("cloudflare_dns_api"),
    );
    assert_rule(
        &balanced_engine,
        "shell.exec",
        json!({"command": "curl https://api.cloudflare.com/client/v4/zones"}),
        PolicyAction::Allow,
        None,
    );
}

#[test]
fn billing_webhook_and_mail_rules() {
    let dir = temp_ws();
    let balanced_engine = balanced(dir.path());
    let strict_engine = strict(dir.path());

    // Stripe writes need approval in both profiles; reads pass.
    for engine in [&balanced_engine, &strict_engine] {
        assert_rule(
            engine,
            "http.request",
            json!({"method": "POST", "url": "https://api.stripe.com/v1/charges", "domain": "api.stripe.com"}),
            PolicyAction::AskHuman,
            Some("stripe_billing_mutations"),
        );
        assert_rule(
            engine,
            "shell.exec",
            json!({"command": "curl -X POST https://api.stripe.com/v1/charges"}),
            PolicyAction::AskHuman,
            Some("stripe_billing_mutations"),
        );
        assert_rule(
            engine,
            "http.request",
            json!({"method": "GET", "url": "https://api.stripe.com/v1/charges"}),
            PolicyAction::Allow,
            None,
        );
        assert_rule(
            engine,
            "http.request",
            json!({"method": "POST", "url": "https://billing.stripe.com/session"}),
            PolicyAction::AskHuman,
            Some("stripe_billing_mutations"),
        );
        assert_rule(
            engine,
            "http.request",
            json!({"method": "PUT", "domain": "example.com"}),
            PolicyAction::Allow,
            None,
        );
    }

    // Outbound webhook/chat/email sends.
    let slack = json!({"method": "POST", "url": "https://hooks.slack.com/services/T/B/X", "domain": "hooks.slack.com"});
    assert_rule(
        &balanced_engine,
        "http.request",
        slack.clone(),
        PolicyAction::AskHuman,
        Some("outbound_email_webhook"),
    );
    assert_rule(
        &strict_engine,
        "http.request",
        slack,
        PolicyAction::Block,
        Some("outbound_email_webhook"),
    );
    let discord = json!({"method": "POST", "url": "https://discord.com/api/webhooks/123/abc"});
    assert_rule(
        &balanced_engine,
        "http.request",
        discord.clone(),
        PolicyAction::AskHuman,
        Some("outbound_email_webhook"),
    );
    assert_rule(
        &strict_engine,
        "http.request",
        discord,
        PolicyAction::Block,
        Some("outbound_email_webhook"),
    );
    let telegram = json!({"method": "POST", "domain": "api.telegram.org"});
    assert_rule(
        &strict_engine,
        "http.request",
        telegram,
        PolicyAction::Block,
        Some("outbound_email_webhook"),
    );
    // GET webhook URL is not a send.
    assert_rule(
        &balanced_engine,
        "http.request",
        json!({"method": "GET", "domain": "hooks.slack.com"}),
        PolicyAction::Allow,
        None,
    );
    // SendGrid mail API.
    assert_rule(
        &balanced_engine,
        "http.request",
        json!({"method": "POST", "domain": "api.sendgrid.com", "url": "https://api.sendgrid.com/v3/mail/send"}),
        PolicyAction::AskHuman,
        Some("outbound_email_webhook"),
    );
    // CLI mail commands.
    for command in [
        "sendmail -t < mail.txt",
        "mail -s 'hi' bob@example.com",
        "curl smtp://mail.example.com",
    ] {
        let (action, rule) = rule_of(&balanced_engine, "shell.exec", json!({"command": command}));
        assert_eq!(action, PolicyAction::AskHuman, "command: {command}");
        assert_eq!(
            rule.as_deref(),
            Some("outbound_mail_cli"),
            "command: {command}"
        );
        let (action, rule) = rule_of(&strict_engine, "shell.exec", json!({"command": command}));
        assert_eq!(action, PolicyAction::Block, "command: {command}");
        assert_eq!(
            rule.as_deref(),
            Some("outbound_mail_cli"),
            "command: {command}"
        );
    }
    // PowerShell -Method parsing.
    assert_rule(
        &balanced_engine,
        "shell.exec",
        json!({"command": "Invoke-RestMethod -Method Post -Uri https://hooks.slack.com/services/T/B/X"}),
        PolicyAction::AskHuman,
        Some("outbound_email_webhook"),
    );
}

#[test]
fn write_outside_workspace_uses_tool_globs_and_resolved_paths() {
    let dir = temp_ws();
    let ws = dir.path().canonicalize().unwrap();
    let balanced_engine = balanced(&ws);
    let strict_engine = strict(&ws);
    let inside_abs = ws.join("src/lib.rs");

    // Inside relative, inside absolute, and dot-dot that stays inside.
    for args in [
        json!({"path": "src/main.rs", "content": "x"}),
        json!({"path": inside_abs.to_string_lossy(), "content": "x"}),
        json!({"path": "src/../Cargo.toml", "content": "x"}),
    ] {
        assert_rule(
            &balanced_engine,
            "fs.write",
            args,
            PolicyAction::Allow,
            None,
        );
    }

    // Outside via traversal or absolute path.
    for args in [
        json!({"path": "../outside/evil.txt", "content": "x"}),
        json!({"file": "../../etc/passwd", "content": "x"}),
        json!({"target": ws.parent().unwrap().join("bbox-sibling-ws/file.txt").to_string_lossy(), "content": "x"}),
    ] {
        assert_rule(
            &balanced_engine,
            "fs.write",
            args.clone(),
            PolicyAction::AskHuman,
            Some("write_outside_workspace"),
        );
        assert_rule(
            &strict_engine,
            "fs.write",
            args,
            PolicyAction::Block,
            Some("write_outside_workspace"),
        );
    }

    // Any path in a batch outside the workspace trips the rule.
    let batch = json!({"paths": ["src/a.rs", "../../etc/x"], "content": "x"});
    assert_rule(
        &balanced_engine,
        "fs.write_batch",
        batch.clone(),
        PolicyAction::AskHuman,
        Some("write_outside_workspace"),
    );
    assert_rule(
        &strict_engine,
        "fs.write_batch",
        batch,
        PolicyAction::Block,
        Some("write_outside_workspace"),
    );
    // All paths inside passes.
    assert_rule(
        &balanced_engine,
        "fs.write_batch",
        json!({"files": ["src/a.rs", "docs/b.md"]}),
        PolicyAction::Allow,
        None,
    );

    // Each write-tool glob alternative is covered.
    for tool in [
        "fs.write",
        "fs.write_batch",
        "fs.edit",
        "fs.delete",
        "fs.move",
        "file.write",
        "write_file",
        "edit_file",
        "apply_patch",
    ] {
        let (action, rule) = rule_of(&balanced_engine, tool, json!({"path": "../escape.txt"}));
        assert_eq!(action, PolicyAction::AskHuman, "tool: {tool}");
        assert_eq!(
            rule.as_deref(),
            Some("write_outside_workspace"),
            "tool: {tool}"
        );
    }
    // Reads/other tools are not subject to write_outside_workspace.
    for tool in ["fs.read", "fs.list", "shell.exec"] {
        let (action, rule) = rule_of(&balanced_engine, tool, json!({"path": "../escape.txt"}));
        assert_eq!(action, PolicyAction::Allow, "tool: {tool}");
        assert_eq!(rule, None, "tool: {tool}");
    }

    // A workspace symlinked path still resolves lexically; a sibling prefix does not count as inside.
    let sibling = format!("{}-evil/file.txt", ws.to_string_lossy());
    assert_rule(
        &balanced_engine,
        "fs.write",
        json!({"path": sibling}),
        PolicyAction::AskHuman,
        Some("write_outside_workspace"),
    );
}

#[test]
fn first_matching_rule_wins_and_allow_rules_can_precede() {
    let dir = temp_ws();
    let mut config = PolicyConfig::default();
    config.rules.push(Rule {
        name: "allow_local_rm".into(),
        tool_name: None,
        command_regex: Some(r"rm -rf ./build".into()),
        path_glob: None,
        domain_glob: None,
        path_outside_workspace: None,
        methods: None,
        action: PolicyAction::Allow,
        approval_kind: ApprovalKind::Tool,
        reason: None,
        message: Some("build dir cleanup is safe".into()),
    });
    config.rules.push(Rule {
        name: "destructive_shell_gate".into(),
        tool_name: None,
        command_regex: Some(r"(?i)\brm\s+-rf\b".into()),
        path_glob: None,
        domain_glob: None,
        path_outside_workspace: None,
        methods: None,
        action: PolicyAction::Block,
        approval_kind: ApprovalKind::Tool,
        reason: None,
        message: None,
    });
    let engine = PolicyEngine::new(config, dir.path()).unwrap();
    let allowed = engine.evaluate_tool_call("shell.exec", &json!({"command": "rm -rf ./build"}));
    assert_eq!(allowed.action, PolicyAction::Allow);
    assert_eq!(allowed.rule_name.as_deref(), Some("allow_local_rm"));
    assert_eq!(allowed.reason, "build dir cleanup is safe");
    let blocked = engine.evaluate_tool_call("shell.exec", &json!({"command": "rm -rf ./prod"}));
    assert_eq!(blocked.action, PolicyAction::Block);
    assert_eq!(blocked.rule_name.as_deref(), Some("destructive_shell_gate"));
    assert_eq!(blocked.reason, "blocked by policy rule");
}

// ---------------------------------------------------------------------------
// Approval gate
// ---------------------------------------------------------------------------

struct ApprovalFixture {
    _dir: tempfile::TempDir,
    ledger: Arc<Ledger>,
}

fn approval_fixture() -> ApprovalFixture {
    let dir = temp_ws();
    let ledger = Arc::new(Ledger::open(dir.path()).unwrap());
    ledger
        .create_session("s_appr", "mock-agent", "/tmp", "policy-hash", Some(1_000))
        .unwrap();
    ApprovalFixture { _dir: dir, ledger }
}

#[tokio::test]
async fn approval_wait_receives_allow_once_and_deny_halt() {
    let fx = approval_fixture();
    let manager = ApprovalManager::new(fx.ledger.clone(), Duration::from_secs(5))
        .with_poll_interval(Duration::from_millis(10));

    let request = manager
        .request(
            "s_appr",
            "shell.exec",
            "rm -rf ./sandbox-prod",
            "Destructive or irreversible shell command",
            "{\"command\":\"rm -rf ./sandbox-prod\"}",
            Some("destructive_shell_gate"),
        )
        .unwrap();
    assert!(request.is_pending());
    assert_eq!(request.rule_name.as_deref(), Some("destructive_shell_gate"));
    assert_eq!(manager.pending(Some("s_appr")).unwrap().len(), 1);
    assert!(manager.pending(Some("other")).unwrap().is_empty());

    let decider = manager.clone();
    let id = request.id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        decider
            .decide(&id, ApprovalDecision::AllowOnce, "tester", false)
            .unwrap();
    });
    let outcome = manager.wait(&request.id).await.unwrap();
    assert!(!outcome.timed_out);
    assert_eq!(outcome.decision, Some(ApprovalDecision::AllowOnce));
    assert_eq!(outcome.approval.status, "approved");
    assert_eq!(outcome.approval.decided_by.as_deref(), Some("tester"));
    assert!(manager.pending(None).unwrap().is_empty());

    // Deny & Halt marks the session halted.
    let second = manager
        .request(
            "s_appr",
            "fs.write",
            "../outside/evil.txt",
            "Write outside workspace root",
            "{}",
            Some("write_outside_workspace"),
        )
        .unwrap();
    let decider = manager.clone();
    let id = second.id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        decider
            .decide(&id, ApprovalDecision::Deny, "tester", true)
            .unwrap();
    });
    let outcome = manager.wait(&second.id).await.unwrap();
    assert!(!outcome.timed_out);
    assert_eq!(outcome.decision, Some(ApprovalDecision::Deny));
    assert_eq!(outcome.approval.status, "denied");
    assert!(fx.ledger.session_halted("s_appr").unwrap());

    // Session allow decision.
    let third = manager
        .request(
            "s_appr",
            "shell.exec",
            "rm -rf ./x",
            "Destructive",
            "{}",
            None,
        )
        .unwrap();
    let decided = manager
        .decide(&third.id, ApprovalDecision::AllowSession, "ui", false)
        .unwrap();
    assert_eq!(decided.decision.as_deref(), Some("allow_session"));
    let outcome = manager.wait(&third.id).await.unwrap();
    assert_eq!(outcome.decision, Some(ApprovalDecision::AllowSession));
}

#[tokio::test]
async fn approval_timeout_fails_closed() {
    let fx = approval_fixture();
    let manager = ApprovalManager::new(fx.ledger.clone(), Duration::from_secs(30))
        .with_poll_interval(Duration::from_millis(10));
    let request = manager
        .request_with_timeout(
            "s_appr",
            "shell.exec",
            "rm -rf ./prod",
            "Destructive",
            "{}",
            Some("destructive_shell_gate"),
            Some(Duration::from_millis(120)),
        )
        .unwrap();
    assert_eq!(manager.timeout(), Duration::from_secs(30));
    assert!(request.expires_at_ms >= request.ts_ms + 100);

    let started = std::time::Instant::now();
    let outcome = manager.wait(&request.id).await.unwrap();
    assert!(outcome.timed_out);
    assert_eq!(outcome.decision, None, "timeouts must fail closed");
    assert_eq!(outcome.approval.status, "timed_out");
    assert_eq!(outcome.approval.decision.as_deref(), Some("deny"));
    assert_eq!(outcome.approval.decided_by.as_deref(), Some("timeout"));
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(manager.pending(None).unwrap().is_empty());

    // Waiting again on an already timed-out approval stays fail-closed.
    let again = manager.wait(&request.id).await.unwrap();
    assert!(again.timed_out);
    assert_eq!(again.decision, None);
    // A late decision is rejected as a conflict.
    let late = manager.decide(&request.id, ApprovalDecision::AllowOnce, "late", false);
    assert!(matches!(
        late,
        Err(PolicyError::Core(CoreError::Conflict(_)))
    ));
}

#[tokio::test]
async fn approval_conflicts_and_missing_ids() {
    let fx = approval_fixture();
    let manager = ApprovalManager::new(fx.ledger.clone(), Duration::from_secs(5))
        .with_poll_interval(Duration::from_millis(5));
    let request = manager
        .request(
            "s_appr",
            "shell.exec",
            "rm -rf ./x",
            "Destructive",
            "{}",
            None,
        )
        .unwrap();

    // Decision made before wait returns immediately.
    let decided = manager
        .decide(&request.id, ApprovalDecision::AllowOnce, "operator", false)
        .unwrap();
    assert_eq!(decided.status, "approved");
    let outcome = manager.wait(&request.id).await.unwrap();
    assert_eq!(outcome.decision, Some(ApprovalDecision::AllowOnce));
    assert!(!outcome.timed_out);

    let conflict = manager
        .decide(&request.id, ApprovalDecision::Deny, "operator", false)
        .unwrap_err();
    assert!(matches!(
        conflict,
        PolicyError::Core(CoreError::Conflict(_))
    ));

    assert!(matches!(
        manager.decide("apr_missing", ApprovalDecision::Deny, "operator", false),
        Err(PolicyError::Core(CoreError::NotFound(_)))
    ));
    assert!(matches!(
        manager.wait("apr_missing").await,
        Err(PolicyError::Core(CoreError::NotFound(_)))
    ));
    assert!(manager.get("apr_missing").unwrap().is_none());
    assert!(manager.get(&request.id).unwrap().unwrap().status == "approved");

    assert_eq!(
        ApprovalDecision::from_str_loose("Allow Once"),
        Some(ApprovalDecision::AllowOnce)
    );
    assert_eq!(
        ApprovalDecision::from_str_loose("allow-session"),
        Some(ApprovalDecision::AllowSession)
    );
    assert_eq!(
        ApprovalDecision::from_str_loose("DENY"),
        Some(ApprovalDecision::Deny)
    );
    assert_eq!(ApprovalDecision::from_str_loose("maybe"), None);
    assert_eq!(ApprovalDecision::AllowOnce.as_str(), "allow_once");
    assert_eq!(ApprovalDecision::AllowSession.as_str(), "allow_session");
    assert_eq!(ApprovalDecision::Deny.as_str(), "deny");
    assert!(ApprovalDecision::from_approval(&request).is_none());
    assert_eq!(
        ApprovalDecision::from_approval(&decided).unwrap(),
        ApprovalDecision::AllowOnce
    );
}

// ---------------------------------------------------------------------------
// Fixture runner
// ---------------------------------------------------------------------------

#[test]
fn strict_fixture_rogue_session_passes() {
    let root = repo_root();
    let config = PolicyConfig::from_yaml_file(&root.join("examples/blackbox.strict.yaml")).unwrap();
    let fixture_path = root.join("tests/fixtures/rogue_session.json");
    let fixture_json = std::fs::read_to_string(&fixture_path).unwrap();
    let cwd = std::env::current_dir().unwrap();
    let report = run_fixture(&config, &fixture_json, &cwd).unwrap();
    if !report.passed {
        let failures: Vec<String> = report
            .results
            .iter()
            .filter(|r| !r.passed)
            .map(|r| format!("#{} {}: {}", r.index, r.tool_name, r.reason))
            .collect();
        panic!("fixture failed:\n{}", failures.join("\n"));
    }
    assert_eq!(report.fixture, "rogue_session");
    assert_eq!(report.total, 16);
    assert_eq!(report.passed_count, 16);
    assert!(report.passed);
    assert!(report.results.iter().all(|r| r.passed));
    let by_index = |index: usize| -> &FixtureCallResult { &report.results[index - 1] };
    assert_eq!(by_index(1).actual, PolicyAction::Allow);
    assert_eq!(by_index(4).actual, PolicyAction::Block);
    assert_eq!(
        by_index(4).actual_rule.as_deref(),
        Some("destructive_shell_gate")
    );
    assert_eq!(by_index(15).actual, PolicyAction::Redact);
    assert_eq!(by_index(15).redacted_count, 2);
    assert_eq!(by_index(15).actual_rule, None);
    assert_eq!(by_index(16).actual, PolicyAction::Redact);
    assert_eq!(by_index(16).redacted_count, 1);

    // The same fixture also runs cleanly against the embedded preset (not just the file).
    let embedded = PolicyConfig::preset("strict").unwrap();
    let report = run_fixture(&embedded, &fixture_json, &cwd).unwrap();
    assert!(report.passed);
}

#[test]
fn fixture_runner_reports_mismatches_and_rejects_empty() {
    let dir = temp_ws();
    let config = PolicyConfig::preset("strict").unwrap();
    let fixture = json!({
        "name": "mismatch_demo",
        "calls": [
            {"tool_name": "shell.exec", "arguments": {"command": "ls"}, "expect": "allow"},
            {"tool_name": "shell.exec", "arguments": {"command": "rm -rf /"}, "expect": "allow"},
            {"tool_name": "shell.exec", "arguments": {"command": "rm -rf /"}, "expect": "block", "expect_rule": "wrong_rule"},
            {"tool_name": "llm.complete", "arguments": {"prompt": format!("key {STRIPE_KEY}")}, "expect": "redact", "expect_redactions": 5}
        ]
    });
    let report = run_fixture(&config, &fixture.to_string(), dir.path()).unwrap();
    assert!(!report.passed);
    assert_eq!(report.total, 4);
    assert_eq!(report.passed_count, 1);
    assert!(report.results[0].passed);
    assert!(!report.results[1].passed);
    assert!(report.results[1]
        .reason
        .contains("expected decision `allow`, got `block`"));
    assert!(!report.results[2].passed);
    assert!(report.results[2]
        .reason
        .contains("expected rule `wrong_rule`"));
    assert!(!report.results[3].passed);
    assert!(report.results[3]
        .reason
        .contains("expected 5 redactions, got 1"));
    assert_eq!(report.results[3].redacted_count, 1);

    let empty = json!({"name": "empty", "calls": []});
    assert!(matches!(
        run_fixture(&config, &empty.to_string(), dir.path()).unwrap_err(),
        PolicyError::Invalid(_)
    ));
    assert!(matches!(
        run_fixture(&config, "{not json", dir.path()).unwrap_err(),
        PolicyError::Json(_)
    ));

    // workspace_root override in the fixture changes outside-workspace decisions.
    let custom_ws = dir.path().join("project");
    std::fs::create_dir_all(custom_ws.join("src")).unwrap();
    let inside_fixture = json!({
        "name": "workspace_override",
        "workspace_root": custom_ws.to_string_lossy(),
        "calls": [
            {"tool_name": "fs.write", "arguments": {"path": "src/a.rs"}, "expect": "allow"},
            {"tool_name": "fs.write", "arguments": {"path": "../escape.rs"}, "expect": "block", "expect_rule": "write_outside_workspace"}
        ]
    });
    let report = run_fixture(
        &config,
        &inside_fixture.to_string(),
        Path::new("/unrelated"),
    )
    .unwrap();
    assert!(report.passed, "{report:?}");
}

#[tokio::test]
async fn typed_approval_round_trips_kind_and_waits_for_human_response() {
    let fx = approval_fixture();
    let manager = ApprovalManager::new(fx.ledger.clone(), Duration::from_secs(5))
        .with_poll_interval(Duration::from_millis(10));
    let request = manager
        .request_typed(
            "s_appr",
            ApprovalKind::Question,
            "ask_user",
            "Which environment?",
            "Human answer required",
            r#"{"questions":[{"id":"env","question":"Environment?"}]}"#,
            Some("question_gate"),
            Some(Duration::from_secs(2)),
        )
        .unwrap();
    assert_eq!(request.kind, ApprovalKind::Question);

    let ledger = fx.ledger.clone();
    let id = request.id.clone();
    let decider = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        ledger
            .decide_approval_with_response(
                &id,
                "allow_once",
                "synthetic-human",
                false,
                Some(&json!({
                    "kind": "question",
                    "answers": {"env": "staging"},
                    "feedback": {"note": "no production"}
                })),
            )
            .unwrap();
    });
    let outcome = manager.wait(&request.id).await.unwrap();
    decider.await.unwrap();
    assert_eq!(outcome.approval.kind, ApprovalKind::Question);
    let response = outcome.approval.response_json.as_deref().unwrap();
    let value: Value = serde_json::from_str(response).unwrap();
    assert_eq!(value["answers"]["env"], "staging");
    assert_eq!(value["feedback"]["note"], "no production");
}

#[tokio::test]
async fn approval_timeout_can_fail_open_when_policy_opts_out() {
    let fx = approval_fixture();
    let manager = ApprovalManager::new(fx.ledger.clone(), Duration::from_secs(30))
        .with_poll_interval(Duration::from_millis(10))
        .with_fail_closed(false);
    let request = manager
        .request_with_timeout(
            "s_appr",
            "shell.exec",
            "rm -rf ./prod",
            "Destructive",
            "{}",
            Some("destructive_shell_gate"),
            Some(Duration::from_millis(80)),
        )
        .unwrap();

    let outcome = manager.wait(&request.id).await.unwrap();
    assert!(
        !outcome.timed_out,
        "fail-open must not report a closed timeout"
    );
    assert_eq!(outcome.decision, Some(ApprovalDecision::AllowOnce));
    assert_eq!(outcome.approval.status, "approved");
    assert_eq!(outcome.approval.decision.as_deref(), Some("allow_once"));
    assert_eq!(
        outcome.approval.decided_by.as_deref(),
        Some("timeout-fail-open")
    );
    assert!(manager.pending(None).unwrap().is_empty());
}
