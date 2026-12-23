// SPDX-License-Identifier: Apache-2.0
//! Shared runtime state for the LLM proxy, MCP shim and embedded Web UI.

use std::collections::HashMap;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bbox_core::{bbox_home, gen_id, now_ms, Ledger};
use bbox_policy::{ApprovalManager, BudgetStatus, PolicyConfig, PolicyEngine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

use crate::error::ProxyError;

/// An event published on the in-process bus (consumed by the Web UI SSE stream).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusEvent {
    pub kind: String,
    pub session_id: String,
    pub ts_ms: i64,
    pub data: Value,
}

/// Broadcast bus for live UI updates. Slow subscribers may lag and skip events.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<BusEvent>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _rx) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn publish(&self, event: BusEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }
}

impl std::fmt::Debug for EventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventBus")
            .field("subscribers", &self.tx.receiver_count())
            .finish()
    }
}

/// Default upstream base URLs for supported providers.
const DEFAULT_UPSTREAMS: [(&str, &str); 6] = [
    ("openai", "https://api.openai.com"),
    ("anthropic", "https://api.anthropic.com"),
    ("gemini", "https://generativelanguage.googleapis.com"),
    ("xai", "https://api.x.ai"),
    ("openrouter", "https://openrouter.ai/api"),
    ("bedrock", "https://bedrock-runtime.us-east-1.amazonaws.com"),
];

/// Provider base URL map. Explicit overrides win over `BBOX_UPSTREAM_*` env vars,
/// which win over the built-in defaults.
#[derive(Debug, Clone)]
pub struct Upstreams {
    bases: HashMap<String, String>,
}

impl Upstreams {
    pub fn from_env_and_overrides(overrides: &HashMap<String, String>) -> Self {
        let mut bases = HashMap::new();
        for (provider, default_base) in DEFAULT_UPSTREAMS {
            let explicit = overrides
                .get(provider)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let env_key = format!("BBOX_UPSTREAM_{}", provider.to_ascii_uppercase());
            let from_env = std::env::var(&env_key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let base = explicit
                .or(from_env)
                .unwrap_or_else(|| default_base.to_string());
            bases.insert(provider.to_string(), base);
        }
        Self { bases }
    }

    pub fn resolve(&self, provider: &str) -> Option<&str> {
        self.bases
            .get(&provider.trim().to_ascii_lowercase())
            .map(|s| s.as_str())
    }

    pub fn providers(&self) -> Vec<String> {
        DEFAULT_UPSTREAMS
            .iter()
            .map(|(p, _)| (*p).to_string())
            .collect()
    }
}

/// Options used to construct a [`ProxyState`].
#[derive(Debug, Clone)]
pub struct RuntimeOptions {
    /// BLACKBOX home (defaults to `BBOX_HOME` or `~/.blackbox`).
    pub home: Option<PathBuf>,
    pub workspace_root: PathBuf,
    /// Existing or new session id (defaults to a fresh `s_<12 hex>` id).
    pub session_id: Option<String>,
    pub harness: String,
    /// Policy configuration (defaults to the `balanced` preset).
    pub policy_config: Option<PolicyConfig>,
    /// Override `budget.max_session_usd`.
    pub budget_override: Option<f64>,
    pub upstream_overrides: HashMap<String, String>,
    pub approval_timeout: Option<Duration>,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            home: None,
            workspace_root: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            session_id: None,
            harness: "generic".to_string(),
            policy_config: None,
            budget_override: None,
            upstream_overrides: HashMap::new(),
            approval_timeout: None,
        }
    }
}

/// Public fields shared by the proxy, MCP shim and UI.
pub struct ProxyStateInner {
    pub ledger: Arc<Ledger>,
    pub policy: Arc<PolicyEngine>,
    pub approvals: Arc<ApprovalManager>,
    pub bus: EventBus,
    pub session_id: String,
    pub harness: String,
    pub workspace_root: PathBuf,
    pub home: PathBuf,
    pub http: reqwest::Client,
    pub upstreams: Upstreams,
    pub started_at_ms: i64,
}

/// Cheap-to-clone shared runtime state.
#[derive(Clone)]
pub struct ProxyState(Arc<ProxyStateInner>);

impl Deref for ProxyState {
    type Target = ProxyStateInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Debug for ProxyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyState")
            .field("session_id", &self.session_id)
            .field("harness", &self.harness)
            .field("home", &self.home)
            .field("workspace_root", &self.workspace_root)
            .finish()
    }
}

impl ProxyState {
    /// Build the runtime state: open the ledger, compile the policy, ensure the
    /// session exists and create the shared HTTP client.
    pub fn new(opts: RuntimeOptions) -> Result<Self, ProxyError> {
        let home = opts.home.unwrap_or_else(bbox_home);
        std::fs::create_dir_all(&home)?;
        let ledger = Arc::new(Ledger::open(&home)?);

        let mut config = opts.policy_config.unwrap_or_else(|| {
            PolicyConfig::preset("balanced").expect("balanced preset must parse")
        });
        if let Some(budget) = opts.budget_override {
            config.budget.max_session_usd = budget;
        }
        config.validate()?;
        let policy = Arc::new(PolicyEngine::new(config, &opts.workspace_root)?);

        let harness = if opts.harness.trim().is_empty() {
            "generic".to_string()
        } else {
            opts.harness.trim().to_string()
        };
        let session_id = opts
            .session_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| gen_id("s"));
        let workspace_str = opts.workspace_root.to_string_lossy().to_string();
        let session = ledger.create_session(
            &session_id,
            &harness,
            &workspace_str,
            policy.policy_hash(),
            None,
        )?;

        let timeout = opts
            .approval_timeout
            .unwrap_or_else(|| policy.approval_timeout());
        let approvals = Arc::new(
            ApprovalManager::new(ledger.clone(), timeout)
                .with_fail_closed(policy.config().approvals.fail_closed),
        );
        let bus = EventBus::new(512);
        let upstreams = Upstreams::from_env_and_overrides(&opts.upstream_overrides);
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .map_err(|e| ProxyError::Http(format!("failed to build HTTP client: {e}")))?;

        Ok(Self(Arc::new(ProxyStateInner {
            ledger,
            policy,
            approvals,
            bus,
            session_id,
            harness,
            workspace_root: opts.workspace_root,
            home,
            http,
            upstreams,
            started_at_ms: session.started_at,
        })))
    }

    /// Publish an event on the in-process bus.
    pub fn publish(&self, kind: &str, data: Value) -> BusEvent {
        let event = BusEvent {
            kind: kind.to_string(),
            session_id: self.session_id.clone(),
            ts_ms: now_ms(),
            data,
        };
        self.bus.publish(event.clone());
        event
    }

    /// Total cost recorded for this session so far.
    pub fn spent_usd(&self) -> f64 {
        self.ledger
            .get_session(&self.session_id)
            .ok()
            .flatten()
            .map(|s| s.total_cost_usd)
            .unwrap_or(0.0)
    }

    /// Current budget evaluation for the session.
    pub fn budget_status(&self) -> BudgetStatus {
        self.policy.check_budget(self.spent_usd())
    }

    pub fn ledger_path(&self) -> PathBuf {
        self.ledger.db_path().to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_overrides_win_and_unknown_providers_are_rejected() {
        let mut overrides = HashMap::new();
        overrides.insert("openai".to_string(), "http://127.0.0.1:9999".to_string());
        let ups = Upstreams::from_env_and_overrides(&overrides);
        assert_eq!(ups.resolve("openai"), Some("http://127.0.0.1:9999"));
        assert_eq!(ups.resolve("OPENAI"), Some("http://127.0.0.1:9999"));
        assert!(ups.resolve("anthropic").is_some());
        assert!(ups.resolve("openrouter").is_some());
        assert!(ups.resolve("bedrock").is_some());
        assert_eq!(ups.resolve("mystery"), None);
        assert_eq!(ups.providers().len(), 6);
    }

    #[test]
    fn bus_delivers_events() {
        let bus = EventBus::new(8);
        let mut rx = bus.subscribe();
        bus.publish(BusEvent {
            kind: "event".to_string(),
            session_id: "s_test".to_string(),
            ts_ms: 1,
            data: serde_json::json!({"a": 1}),
        });
        let got = rx.try_recv().unwrap();
        assert_eq!(got.kind, "event");
        assert_eq!(got.data["a"], 1);
    }
}
