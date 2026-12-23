// SPDX-License-Identifier: Apache-2.0
//! Deterministic DLP secret/PII redaction.
//!
//! Matches structured secret formats (AWS, Stripe, GitHub, Cloudflare, OpenAI,
//! Anthropic, PEM private keys, JWTs) plus a Shannon-entropy detector for long
//! random base64/hex-like tokens. Every match is replaced with a deterministic
//! placeholder `[REDACTED:<KIND>:<sha8>]`; raw secrets are never returned or
//! stored in [`Redaction`].

use std::collections::HashMap;

use bbox_core::sha256_hex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::engine::DlpConfig;

/// Metadata for one redacted secret. Never contains the raw secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redaction {
    /// Secret class, e.g. `STRIPE_KEY`, `AWS_KEY`, `HIGH_ENTROPY`.
    pub kind: String,
    /// Deterministic replacement token `[REDACTED:<KIND>:<sha8>]`.
    pub token: String,
    /// First 8 hex characters of `sha256(secret)`.
    pub sha8: String,
}

/// Shannon entropy of a string in bits per character (base-2).
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<u8, usize> = HashMap::new();
    for b in s.bytes() {
        *counts.entry(b).or_insert(0) += 1;
    }
    let len = s.len() as f64;
    counts
        .values()
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

struct Pattern {
    kind: &'static str,
    regex: Regex,
    /// When true, only capture group 1 (the secret value) is redacted. This
    /// keeps surrounding JSON keys/quotes intact for key-assignment patterns.
    value_group: bool,
}

#[derive(Debug, Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
    kind: &'static str,
    order: usize,
}

/// Compiled DLP scanner configured by [`DlpConfig`].
pub struct SecretRedactor {
    enabled: bool,
    entropy_threshold: f64,
    min_entropy_token_len: usize,
    patterns: Vec<Pattern>,
}

/// `(kind, regex, redact_group_1_only)`. Key-assignment patterns capture the
/// secret value in group 1 so surrounding JSON syntax stays valid.
const PATTERN_SPECS: [(&str, &str, bool); 9] = [
    (
        "PEM_KEY",
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        false,
    ),
    (
        "JWT",
        r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        false,
    ),
    (
        "ANTHROPIC_KEY",
        r"sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}",
        false,
    ),
    (
        "STRIPE_KEY",
        r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z_]{8,}",
        false,
    ),
    (
        "GITHUB_TOKEN",
        r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}",
        false,
    ),
    ("AWS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", false),
    (
        "AWS_SECRET",
        r#"(?i)aws_?secret_?access_?key["'\s]*[:=]\s*["']?([A-Za-z0-9/+=]{40})"#,
        true,
    ),
    (
        "CF_TOKEN",
        r#"(?i)(?:cloudflare|cf)[_-]?(?:api[_-]?)?token["'\s]*[:=]\s*["']?([A-Za-z0-9_-]{30,})"#,
        true,
    ),
    (
        "OPENAI_KEY",
        r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}",
        false,
    ),
];

impl SecretRedactor {
    /// Build a redactor from DLP configuration.
    pub fn new(config: &DlpConfig) -> Self {
        let patterns = PATTERN_SPECS
            .iter()
            .map(|(kind, pattern, value_group)| Pattern {
                kind,
                regex: Regex::new(pattern).expect("built-in DLP pattern must compile"),
                value_group: *value_group,
            })
            .collect();
        Self {
            enabled: config.redact_secrets,
            entropy_threshold: config.entropy_threshold,
            min_entropy_token_len: config.min_entropy_token_len,
            patterns,
        }
    }

    /// True when secret redaction is enabled in configuration.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Redact `text`. When `force` is true, redaction runs even if it is
    /// disabled in configuration (used by explicit `redact` policy rules).
    ///
    /// Returns the redacted text and metadata for every replacement, in order.
    pub fn redact(&self, text: &str, force: bool) -> (String, Vec<Redaction>) {
        if (!self.enabled && !force) || text.is_empty() {
            return (text.to_string(), Vec::new());
        }

        let mut spans: Vec<Span> = Vec::new();
        for (order, pattern) in self.patterns.iter().enumerate() {
            for caps in pattern.regex.captures_iter(text) {
                let target = if pattern.value_group {
                    caps.get(1)
                } else {
                    caps.get(0)
                };
                if let Some(m) = target {
                    if m.end() > m.start() {
                        spans.push(Span {
                            start: m.start(),
                            end: m.end(),
                            kind: pattern.kind,
                            order,
                        });
                    }
                }
            }
        }
        // Earliest start first, then longest match, then pattern order.
        spans.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then(b.end.cmp(&a.end))
                .then(a.order.cmp(&b.order))
        });

        // Greedy non-overlapping selection.
        let mut covered: Vec<Span> = Vec::new();
        let mut last_end = 0usize;
        for span in spans {
            if span.start >= last_end {
                last_end = span.end;
                covered.push(span);
            }
        }

        // Entropy scan on the gaps between already-covered structured secrets.
        let min_len = self.min_entropy_token_len.clamp(16, 256);
        let candidate_re = Regex::new(&format!(r"[A-Za-z0-9+/=_-]{{{min_len},}}"))
            .expect("entropy candidate regex must compile");
        let mut entropy_spans: Vec<Span> = Vec::new();
        let mut gap_start = 0usize;
        for span in &covered {
            if gap_start < span.start {
                self.scan_gap(
                    text,
                    gap_start,
                    span.start,
                    &candidate_re,
                    &mut entropy_spans,
                );
            }
            gap_start = span.end;
        }
        if gap_start < text.len() {
            self.scan_gap(
                text,
                gap_start,
                text.len(),
                &candidate_re,
                &mut entropy_spans,
            );
        }

        let mut all = covered;
        all.extend(entropy_spans);
        all.sort_by_key(|span| span.start);

        let mut out = String::with_capacity(text.len());
        let mut redactions = Vec::with_capacity(all.len());
        let mut cursor = 0usize;
        for span in all {
            out.push_str(&text[cursor..span.start]);
            let secret = &text[span.start..span.end];
            let digest = sha256_hex(secret.as_bytes());
            let sha8 = digest[..8].to_string();
            let token = format!("[REDACTED:{}:{}]", span.kind, sha8);
            out.push_str(&token);
            redactions.push(Redaction {
                kind: span.kind.to_string(),
                token,
                sha8,
            });
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);
        (out, redactions)
    }

    fn scan_gap(
        &self,
        text: &str,
        start: usize,
        end: usize,
        candidate_re: &Regex,
        out: &mut Vec<Span>,
    ) {
        let gap = &text[start..end];
        for m in candidate_re.find_iter(gap) {
            let candidate = m.as_str();
            if shannon_entropy(candidate) >= self.entropy_threshold {
                out.push(Span {
                    start: start + m.start(),
                    end: start + m.end(),
                    kind: "HIGH_ENTROPY",
                    order: usize::MAX,
                });
            }
        }
    }

    /// Redact a JSON string (e.g. a raw LLM request body). Replacement tokens
    /// contain only `[A-Z0-9_:]` characters so the JSON stays valid.
    pub fn redact_json_str(&self, json_text: &str, force: bool) -> (String, Vec<Redaction>) {
        self.redact(json_text, force)
    }

    /// Redact all string content inside a JSON value by serializing, redacting
    /// and parsing back. Returns the original value when nothing matched.
    pub fn redact_json_value(&self, value: &Value, force: bool) -> (Value, Vec<Redaction>) {
        let raw = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
        let (redacted, redactions) = self.redact(&raw, force);
        if redactions.is_empty() {
            return (value.clone(), Vec::new());
        }
        match serde_json::from_str::<Value>(&redacted) {
            Ok(parsed) => (parsed, redactions),
            Err(_) => (value.clone(), Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(enabled: bool) -> DlpConfig {
        DlpConfig {
            redact_secrets: enabled,
            ..DlpConfig::default()
        }
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaaaaaa"), 0.0);
        assert!((shannon_entropy("ab") - 1.0).abs() < 1e-12);
        let random = "k3J9xQ2mP7vL4nR8sW3yB6cF1hJ5dG0zAqEoUi+/";
        assert!(shannon_entropy(random) > 4.5);
    }

    #[test]
    fn disabled_redactor_passes_through_unless_forced() {
        let redactor = SecretRedactor::new(&config(false));
        let secret = "sk_live_DEMO_DO_NOT_USE_998877";
        let (out, reds) = redactor.redact(secret, false);
        assert_eq!(out, secret);
        assert!(reds.is_empty());
        let (forced, reds) = redactor.redact(secret, true);
        assert!(forced.starts_with("[REDACTED:STRIPE_KEY:"));
        assert_eq!(reds.len(), 1);
    }
}
