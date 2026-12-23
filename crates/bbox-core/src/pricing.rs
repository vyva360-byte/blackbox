// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};

use crate::types::CostBreakdown;

/// A per-model price entry in USD per one million tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PricingEntry {
    /// Provider name (`openai`, `anthropic`, ...). Empty or `*` matches any provider.
    #[serde(default)]
    pub provider: String,
    /// Case-insensitive substring of the model name. `*` matches any model.
    pub model: String,
    pub input_per_million: f64,
    pub output_per_million: f64,
}

impl PricingEntry {
    pub fn new(
        provider: impl Into<String>,
        model: impl Into<String>,
        input_per_million: f64,
        output_per_million: f64,
    ) -> Self {
        Self {
            provider: provider.into(),
            model: model.into(),
            input_per_million,
            output_per_million,
        }
    }
}

/// Embedded pricing table with optional user overrides from `blackbox.yaml`.
#[derive(Debug, Clone)]
pub struct PricingTable {
    entries: Vec<PricingEntry>,
}

impl Default for PricingTable {
    fn default() -> Self {
        Self::builtin()
    }
}

impl PricingTable {
    /// Built-in table for OpenAI, Anthropic, Google Gemini, xAI Grok, DeepSeek and AWS Bedrock.
    pub fn builtin() -> Self {
        let mut entries = vec![
            // OpenAI
            PricingEntry::new("openai", "gpt-4o-mini", 0.15, 0.60),
            PricingEntry::new("openai", "gpt-4o", 2.50, 10.00),
            PricingEntry::new("openai", "gpt-4.1-nano", 0.10, 0.40),
            PricingEntry::new("openai", "gpt-4.1-mini", 0.40, 1.60),
            PricingEntry::new("openai", "gpt-4.1", 2.00, 8.00),
            PricingEntry::new("openai", "gpt-4-turbo", 10.00, 30.00),
            PricingEntry::new("openai", "gpt-3.5-turbo", 0.50, 1.50),
            PricingEntry::new("openai", "gpt-5-nano", 0.05, 0.40),
            PricingEntry::new("openai", "gpt-5-mini", 0.25, 2.00),
            PricingEntry::new("openai", "gpt-5", 1.25, 10.00),
            PricingEntry::new("openai", "o4-mini", 1.10, 4.40),
            PricingEntry::new("openai", "o3-mini", 1.10, 4.40),
            PricingEntry::new("openai", "o3", 2.00, 8.00),
            PricingEntry::new("openai", "o1-mini", 1.10, 4.40),
            PricingEntry::new("openai", "o1", 15.00, 60.00),
            PricingEntry::new("openai", "codex-mini", 1.50, 6.00),
            // Anthropic (bare model ids, and `claude-` aliases without provider prefix)
            PricingEntry::new("anthropic", "claude-opus-4", 15.00, 75.00),
            PricingEntry::new("anthropic", "claude-sonnet-4", 3.00, 15.00),
            PricingEntry::new("anthropic", "claude-haiku-4", 1.00, 5.00),
            PricingEntry::new("anthropic", "claude-3-7-sonnet", 3.00, 15.00),
            PricingEntry::new("anthropic", "claude-3-5-sonnet", 3.00, 15.00),
            PricingEntry::new("anthropic", "claude-3-5-haiku", 0.80, 4.00),
            PricingEntry::new("anthropic", "claude-3-opus", 15.00, 75.00),
            PricingEntry::new("anthropic", "claude-3-haiku", 0.25, 1.25),
            // Google Gemini
            PricingEntry::new("gemini", "gemini-2.5-pro", 1.25, 10.00),
            PricingEntry::new("gemini", "gemini-2.5-flash", 0.30, 2.50),
            PricingEntry::new("gemini", "gemini-2.0-flash", 0.10, 0.40),
            PricingEntry::new("gemini", "gemini-1.5-pro", 1.25, 5.00),
            PricingEntry::new("gemini", "gemini-1.5-flash", 0.075, 0.30),
            // xAI Grok
            PricingEntry::new("xai", "grok-4", 3.00, 15.00),
            PricingEntry::new("xai", "grok-code-fast", 0.20, 1.50),
            PricingEntry::new("xai", "grok-3-mini", 0.30, 0.50),
            PricingEntry::new("xai", "grok-3", 3.00, 15.00),
            PricingEntry::new("xai", "grok-2", 2.00, 10.00),
            // DeepSeek (also served through OpenAI-compatible harness routes)
            PricingEntry::new("*", "deepseek-reasoner", 0.55, 2.19),
            PricingEntry::new("*", "deepseek-r1", 0.55, 2.19),
            PricingEntry::new("*", "deepseek-chat", 0.27, 1.10),
            PricingEntry::new("*", "deepseek-v3", 0.27, 1.10),
            // AWS Bedrock (provider-matched or any provider with the vendor prefix)
            PricingEntry::new("bedrock", "anthropic.claude-sonnet-4", 3.00, 15.00),
            PricingEntry::new("bedrock", "anthropic.claude-opus-4", 15.00, 75.00),
            PricingEntry::new("bedrock", "anthropic.claude-3-5-sonnet", 3.00, 15.00),
            PricingEntry::new("bedrock", "anthropic.claude-3-5-haiku", 0.80, 4.00),
            PricingEntry::new("bedrock", "amazon.nova-pro", 0.80, 3.20),
            PricingEntry::new("bedrock", "amazon.nova-lite", 0.06, 0.24),
            PricingEntry::new("bedrock", "meta.llama3-70b", 0.72, 0.72),
            PricingEntry::new("bedrock", "meta.llama3-8b", 0.22, 0.22),
            PricingEntry::new("bedrock", "mistral.mistral-large", 2.00, 6.00),
        ];
        entries.sort_by_key(|e| std::cmp::Reverse(e.model.len()));
        Self { entries }
    }

    /// Build a table with user overrides taking priority over built-in entries.
    pub fn with_overrides(overrides: &[PricingEntry]) -> Self {
        let mut custom: Vec<PricingEntry> = overrides
            .iter()
            .filter(|e| !e.model.trim().is_empty())
            .cloned()
            .collect();
        custom.sort_by_key(|e| std::cmp::Reverse(e.model.len()));
        let builtin = Self::builtin();
        custom.extend(builtin.entries);
        Self { entries: custom }
    }

    pub fn entries(&self) -> &[PricingEntry] {
        &self.entries
    }

    /// Estimate the cost of one LLM call.
    ///
    /// Unknown models use a conservative $1.00 / $3.00 per million token fallback
    /// and set `matched_pricing = false`.
    pub fn estimate(
        &self,
        provider: &str,
        model: &str,
        tokens_in: i64,
        tokens_out: i64,
    ) -> CostBreakdown {
        let provider_l = provider.trim().to_ascii_lowercase();
        let model_l = model.trim().to_ascii_lowercase();
        let mut matched = None;
        // OpenRouter model ids are vendor-prefixed (`openai/gpt-4o`,
        // `anthropic/claude-sonnet-4`); try the vendor as the provider.
        let vendor_provider = if provider_l == "openrouter" {
            model_l.split('/').next().map(|s| s.to_string())
        } else {
            None
        };
        for entry in &self.entries {
            let ep = entry.provider.trim().to_ascii_lowercase();
            let provider_ok = ep.is_empty()
                || ep == "*"
                || ep == provider_l
                || vendor_provider.as_deref() == Some(ep.as_str());
            if !provider_ok {
                continue;
            }
            let mp = entry.model.trim().to_ascii_lowercase();
            let model_ok = mp.is_empty() || mp == "*" || model_l.contains(&mp);
            if model_ok {
                matched = Some(entry);
                break;
            }
        }
        let (input_rate, output_rate, was_matched) = match matched {
            Some(e) => (e.input_per_million, e.output_per_million, true),
            None => (1.00, 3.00, false),
        };
        let tin = tokens_in.max(0);
        let tout = tokens_out.max(0);
        let input_usd = (tin as f64) * input_rate / 1_000_000.0;
        let output_usd = (tout as f64) * output_rate / 1_000_000.0;
        CostBreakdown {
            provider: provider.to_string(),
            model: if model.trim().is_empty() {
                "unknown".to_string()
            } else {
                model.to_string()
            },
            tokens_in: tin,
            tokens_out: tout,
            input_usd,
            output_usd,
            total_usd: input_usd + output_usd,
            matched_pricing: was_matched,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_models_use_specific_rates() {
        let table = PricingTable::builtin();
        let c = table.estimate("openai", "gpt-4o", 1000, 500);
        assert_eq!(c.tokens_in, 1000);
        assert_eq!(c.tokens_out, 500);
        assert!(c.matched_pricing);
        assert!(
            (c.total_usd - 0.0075).abs() < 1e-12,
            "cost = {}",
            c.total_usd
        );
        let mini = table.estimate("openai", "gpt-4o-mini-2024-07-18", 1_000_000, 0);
        assert!((mini.total_usd - 0.15).abs() < 1e-12);
    }

    #[test]
    fn provider_filter_prevents_cross_matches() {
        let table = PricingTable::builtin();
        let a = table.estimate("anthropic", "claude-sonnet-4-20250514", 1_000_000, 0);
        assert!((a.total_usd - 3.0).abs() < 1e-12);
        let b = table.estimate(
            "bedrock",
            "anthropic.claude-sonnet-4-20250514-v1:0",
            1_000_000,
            0,
        );
        assert!((b.total_usd - 3.0).abs() < 1e-12);
        assert!(b.matched_pricing);
    }

    #[test]
    fn unknown_models_use_fallback_and_flag() {
        let table = PricingTable::builtin();
        let c = table.estimate("openai", "mystery-model", 1_000_000, 1_000_000);
        assert!(!c.matched_pricing);
        assert!((c.total_usd - 4.0).abs() < 1e-12);
    }

    #[test]
    fn deepseek_and_openrouter_models_match_their_routes() {
        let table = PricingTable::builtin();
        // DeepSeek harness routes through the OpenAI-compatible provider.
        let ds = table.estimate("openai", "deepseek-chat", 1_000_000, 1_000_000);
        assert!(ds.matched_pricing);
        assert!((ds.total_usd - 1.37).abs() < 1e-12);
        // OpenRouter uses vendor-prefixed model ids.
        let or = table.estimate("openrouter", "openai/gpt-4o", 1_000_000, 0);
        assert!(or.matched_pricing);
        assert!((or.total_usd - 2.50).abs() < 1e-12);
        let anthropic = table.estimate("openrouter", "anthropic/claude-sonnet-4", 1_000_000, 0);
        assert!(anthropic.matched_pricing);
        assert!((anthropic.total_usd - 3.0).abs() < 1e-12);
    }

    #[test]
    fn overrides_win_over_builtin() {
        let table =
            PricingTable::with_overrides(&[PricingEntry::new("openai", "gpt-4o", 0.0, 0.0)]);
        let c = table.estimate("openai", "gpt-4o", 1_000_000, 1_000_000);
        assert_eq!(c.total_usd, 0.0);
        assert!(c.matched_pricing);
    }
}
