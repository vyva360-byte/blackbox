// SPDX-License-Identifier: Apache-2.0
//! Repetitive tool-call and consecutive-error circuit breaker.

use std::collections::{HashMap, VecDeque};

use bbox_core::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Result of a loop-breaker check or update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopStatus {
    pub tripped: bool,
    pub reason: Option<String>,
    /// Number of identical tool calls observed inside the sliding window.
    pub identical_count: usize,
    /// Consecutive failures observed without an intervening success.
    pub consecutive_errors: usize,
}

/// Sticky circuit breaker for identical tool calls and consecutive failures.
///
/// Once tripped, the breaker stays tripped until [`LoopBreaker::reset`] is
/// called.
#[derive(Debug, Clone)]
pub struct LoopBreaker {
    max_identical: u32,
    max_consecutive_errors: u32,
    window_ms: i64,
    calls: HashMap<String, VecDeque<i64>>,
    consecutive_errors: usize,
    last_identical_count: usize,
    tripped: bool,
    reason: Option<String>,
}

impl LoopBreaker {
    /// Create a breaker. A threshold of `0` disables that specific check.
    pub fn new(max_identical: u32, max_consecutive_errors: u32, window_secs: u64) -> Self {
        let window_ms = (window_secs as i64).saturating_mul(1000).max(1);
        Self {
            max_identical,
            max_consecutive_errors,
            window_ms,
            calls: HashMap::new(),
            consecutive_errors: 0,
            last_identical_count: 0,
            tripped: false,
            reason: None,
        }
    }

    /// Deterministic hash identifying a tool call (tool name + canonical JSON of
    /// arguments, independent of object key order).
    pub fn signal_hash(tool_name: &str, arguments: &Value) -> String {
        let canonical = canonical_json(arguments);
        sha256_hex(format!("{tool_name}|{canonical}").as_bytes())
    }

    fn prune(&mut self, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        self.calls.retain(|_, queue| {
            while let Some(&front) = queue.front() {
                if front <= cutoff {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            !queue.is_empty()
        });
    }

    fn status(&self) -> LoopStatus {
        LoopStatus {
            tripped: self.tripped,
            reason: self.reason.clone(),
            identical_count: self.last_identical_count,
            consecutive_errors: self.consecutive_errors,
        }
    }

    fn trip(&mut self, reason: &str) {
        self.tripped = true;
        if self.reason.is_none() {
            self.reason = Some(reason.to_string());
        }
    }

    /// Record a tool call attempt. The 4th identical call inside the window
    /// (when `max_identical == 4`) trips the breaker and returns `tripped = true`.
    pub fn check_tool_call(&mut self, signal_hash: &str, now_ms: i64) -> LoopStatus {
        self.prune(now_ms);
        let queue = self.calls.entry(signal_hash.to_string()).or_default();
        queue.push_back(now_ms);
        let count = queue.len();
        self.last_identical_count = count;
        if self.max_identical > 0 && count >= self.max_identical as usize {
            self.trip("identical_tool_call_loop");
        }
        self.status()
    }

    /// Record the outcome of a tool call. Success resets the consecutive-error
    /// counter; failures increment it and trip at the configured threshold.
    pub fn record_result(&mut self, failed: bool, now_ms: i64) -> LoopStatus {
        self.prune(now_ms);
        if failed {
            self.consecutive_errors = self.consecutive_errors.saturating_add(1);
            if self.max_consecutive_errors > 0
                && self.consecutive_errors >= self.max_consecutive_errors as usize
            {
                self.trip("consecutive_errors");
            }
        } else {
            self.consecutive_errors = 0;
        }
        self.status()
    }

    /// Record an LLM request outcome. `None` only reads the current status,
    /// `Some(false)` resets consecutive errors, `Some(true)` increments them.
    pub fn check_llm(&mut self, failed: Option<bool>) -> LoopStatus {
        match failed {
            None => {}
            Some(false) => self.consecutive_errors = 0,
            Some(true) => {
                self.consecutive_errors = self.consecutive_errors.saturating_add(1);
                if self.max_consecutive_errors > 0
                    && self.consecutive_errors >= self.max_consecutive_errors as usize
                {
                    self.trip("consecutive_errors");
                }
            }
        }
        self.status()
    }

    /// Clear all breaker state.
    pub fn reset(&mut self) {
        self.calls.clear();
        self.consecutive_errors = 0;
        self.last_identical_count = 0;
        self.tripped = false;
        self.reason = None;
    }

    /// True when the breaker is tripped.
    pub fn is_tripped(&self) -> bool {
        self.tripped
    }
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|key| {
                    let key_json = serde_json::to_string(*key).unwrap_or_default();
                    format!("{key_json}:{}", canonical_json(&map[*key]))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signal_hash_ignores_object_key_order() {
        let a = LoopBreaker::signal_hash("shell.exec", &json!({"command": "ls", "cwd": "/tmp"}));
        let b = LoopBreaker::signal_hash("shell.exec", &json!({"cwd": "/tmp", "command": "ls"}));
        let c = LoopBreaker::signal_hash("shell.exec", &json!({"cwd": "/tmp", "command": "pwd"}));
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn fourth_identical_call_trips_and_is_sticky() {
        let mut breaker = LoopBreaker::new(4, 5, 60);
        let signal = LoopBreaker::signal_hash("shell.exec", &json!({"command": "rm -rf x"}));
        for i in 0..3 {
            let status = breaker.check_tool_call(&signal, 1000 + i * 100);
            assert!(!status.tripped, "call {i} should not trip");
            assert_eq!(status.identical_count, (i + 1) as usize);
        }
        let status = breaker.check_tool_call(&signal, 1300);
        assert!(status.tripped);
        assert_eq!(status.reason.as_deref(), Some("identical_tool_call_loop"));
        assert_eq!(status.identical_count, 4);
        let later = breaker.check_tool_call(&signal, 1400);
        assert!(later.tripped);
        assert_eq!(later.identical_count, 5);
        breaker.reset();
        assert!(!breaker.is_tripped());
    }

    #[test]
    fn window_expiry_allows_new_calls() {
        let mut breaker = LoopBreaker::new(4, 5, 60);
        let signal = LoopBreaker::signal_hash("tool", &json!({}));
        assert!(!breaker.check_tool_call(&signal, 0).tripped);
        assert!(!breaker.check_tool_call(&signal, 10_000).tripped);
        assert!(!breaker.check_tool_call(&signal, 20_000).tripped);
        // Window is (now - 60s, now]: at t=70_000 both t=0 and t=10_000 expired.
        let status = breaker.check_tool_call(&signal, 70_000);
        assert!(!status.tripped);
        assert_eq!(status.identical_count, 2);
        let status = breaker.check_tool_call(&signal, 71_000);
        assert!(!status.tripped);
        assert_eq!(status.identical_count, 3);
        let status = breaker.check_tool_call(&signal, 72_000);
        assert!(status.tripped);
        assert_eq!(status.identical_count, 4);
    }

    #[test]
    fn consecutive_errors_trip_and_success_resets() {
        let mut breaker = LoopBreaker::new(4, 5, 60);
        for _ in 0..4 {
            assert!(!breaker.record_result(true, 100).tripped);
        }
        let ok = breaker.record_result(false, 200);
        assert!(!ok.tripped);
        assert_eq!(ok.consecutive_errors, 0);
        for _ in 0..4 {
            assert!(!breaker.record_result(true, 300).tripped);
        }
        let status = breaker.record_result(true, 400);
        assert!(status.tripped);
        assert_eq!(status.reason.as_deref(), Some("consecutive_errors"));
        assert_eq!(status.consecutive_errors, 5);
    }

    #[test]
    fn disabled_thresholds_never_trip() {
        let mut breaker = LoopBreaker::new(0, 0, 60);
        let signal = LoopBreaker::signal_hash("tool", &json!({}));
        for i in 0..20 {
            assert!(!breaker.check_tool_call(&signal, i).tripped);
            assert!(!breaker.record_result(true, i).tripped);
            assert!(!breaker.check_llm(Some(true)).tripped);
        }
    }

    #[test]
    fn llm_outcomes_use_consecutive_error_counter() {
        let mut breaker = LoopBreaker::new(4, 3, 60);
        assert!(!breaker.check_llm(Some(true)).tripped);
        assert!(!breaker.check_llm(Some(true)).tripped);
        assert!(breaker.check_llm(Some(true)).tripped);
        assert!(breaker.check_llm(None).tripped);
        breaker.reset();
        assert!(!breaker.check_llm(None).tripped);
        assert!(!breaker.check_llm(Some(true)).tripped);
        assert_eq!(breaker.check_llm(Some(false)).consecutive_errors, 0);
    }
}
