// SPDX-License-Identifier: Apache-2.0
//! Incremental SSE / JSON usage parser for LLM provider responses.
//!
//! The parser consumes raw upstream byte chunks as they arrive (never buffering
//! a full response), extracting token usage, assistant text, tool-call names,
//! finish reasons and the model name. When a provider omits usage, token counts
//! are estimated from character counts.

use bbox_core::UsageSource;
use serde_json::Value;

/// Token estimate from a character count (~4 characters per token).
pub fn estimate_tokens(chars: usize) -> i64 {
    if chars == 0 {
        0
    } else {
        chars.div_ceil(4) as i64
    }
}

const PREVIEW_CAP_CHARS: usize = 4000;

/// Incremental response parser.
#[derive(Debug, Clone)]
pub struct UsageParser {
    provider: String,
    buffer: Vec<u8>,
    prompt_tokens: Option<i64>,
    completion_tokens: Option<i64>,
    preview_text: String,
    output_chars: usize,
    tool_calls: Vec<String>,
    finish_reason: Option<String>,
    model: Option<String>,
}

impl UsageParser {
    pub fn new(provider: &str) -> Self {
        Self {
            provider: provider.trim().to_ascii_lowercase(),
            buffer: Vec::new(),
            prompt_tokens: None,
            completion_tokens: None,
            preview_text: String::new(),
            output_chars: 0,
            tool_calls: Vec::new(),
            finish_reason: None,
            model: None,
        }
    }

    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// Feed a raw upstream chunk (SSE lines or a raw JSON body).
    pub fn feed(&mut self, chunk: &[u8]) {
        self.buffer.extend_from_slice(chunk);
        while let Some(pos) = self.buffer.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=pos).collect();
            self.handle_line(&line);
        }
    }

    /// Process any trailing bytes not terminated by a newline.
    pub fn finish(&mut self) {
        if !self.buffer.is_empty() {
            let line = std::mem::take(&mut self.buffer);
            self.handle_line(&line);
        }
    }

    /// Feed a parsed JSON value (for non-streaming responses or tests).
    pub fn feed_json(&mut self, value: &Value) {
        self.consume(value);
    }

    fn handle_line(&mut self, raw_line: &[u8]) {
        let line = String::from_utf8_lossy(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            return;
        }
        let payload = if let Some(rest) = trimmed.strip_prefix("data:") {
            rest.trim()
        } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
            trimmed
        } else {
            // `event:`, `id:`, `retry:` and unknown SSE fields are ignored.
            return;
        };
        if payload.is_empty() || payload == "[DONE]" {
            return;
        }
        if let Ok(value) = serde_json::from_str::<Value>(payload) {
            self.consume(&value);
        }
    }

    fn consume(&mut self, value: &Value) {
        if self.model.is_none() {
            let found = value
                .get("model")
                .and_then(Value::as_str)
                .or_else(|| value.pointer("/message/model").and_then(Value::as_str))
                .or_else(|| value.pointer("/response/model").and_then(Value::as_str))
                .or_else(|| value.get("modelVersion").and_then(Value::as_str));
            if let Some(model) = found {
                self.model = Some(model.to_string());
            }
        }

        if let Some(usage) = value.get("usage").filter(|u| u.is_object()) {
            self.extract_usage(usage);
        }
        if let Some(usage) = value.pointer("/message/usage").filter(|u| u.is_object()) {
            self.extract_usage(usage);
        }
        if let Some(usage) = value.pointer("/response/usage").filter(|u| u.is_object()) {
            self.extract_usage(usage);
        }
        if let Some(meta) = value.get("usageMetadata").filter(|u| u.is_object()) {
            if let Some(p) = meta.get("promptTokenCount").and_then(Value::as_i64) {
                self.prompt_tokens = Some(p);
            }
            if let Some(c) = meta.get("candidatesTokenCount").and_then(Value::as_i64) {
                self.completion_tokens = Some(c);
            }
        }

        // OpenAI Chat Completions (streaming deltas and non-streaming messages).
        if let Some(choices) = value.get("choices").and_then(Value::as_array) {
            for choice in choices {
                if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
                    self.finish_reason = Some(reason.to_string());
                }
                if let Some(delta) = choice.get("delta") {
                    if let Some(text) = delta.get("content").and_then(Value::as_str) {
                        self.add_text(text);
                    }
                    if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                        for tc in tcs {
                            if let Some(name) = tc
                                .pointer("/function/name")
                                .and_then(Value::as_str)
                                .or_else(|| tc.get("name").and_then(Value::as_str))
                            {
                                self.add_tool_call(name);
                            }
                        }
                    }
                }
                if let Some(msg) = choice.get("message") {
                    if let Some(text) = msg.get("content").and_then(Value::as_str) {
                        self.add_text(text);
                    }
                    if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                        for tc in tcs {
                            if let Some(name) = tc
                                .pointer("/function/name")
                                .and_then(Value::as_str)
                                .or_else(|| tc.get("name").and_then(Value::as_str))
                            {
                                self.add_tool_call(name);
                            }
                        }
                    }
                }
            }
        }

        // OpenAI Responses API streaming text deltas.
        if value.get("type").and_then(Value::as_str) == Some("response.output_text.delta") {
            if let Some(text) = value.get("delta").and_then(Value::as_str) {
                self.add_text(text);
            }
        }

        // Anthropic streaming events and non-streaming responses.
        match value.get("type").and_then(Value::as_str) {
            Some("content_block_start") => {
                if let Some(block) = value.get("content_block") {
                    if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                        if let Some(name) = block.get("name").and_then(Value::as_str) {
                            self.add_tool_call(name);
                        }
                    }
                    if let Some(text) = block.get("text").and_then(Value::as_str) {
                        self.add_text(text);
                    }
                }
            }
            Some("content_block_delta") => {
                if let Some(delta) = value.get("delta") {
                    if let Some(text) = delta.get("text").and_then(Value::as_str) {
                        self.add_text(text);
                    }
                    if let Some(partial) = delta.get("partial_json").and_then(Value::as_str) {
                        self.output_chars += partial.chars().count();
                    }
                }
            }
            Some("message_delta") => {
                if let Some(reason) = value.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    self.finish_reason = Some(reason.to_string());
                }
            }
            _ => {}
        }
        if let Some(blocks) = value.get("content").and_then(Value::as_array) {
            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        if let Some(text) = block.get("text").and_then(Value::as_str) {
                            self.add_text(text);
                        }
                    }
                    Some("tool_use") => {
                        if let Some(name) = block.get("name").and_then(Value::as_str) {
                            self.add_tool_call(name);
                        }
                    }
                    _ => {}
                }
            }
        }

        // Google Gemini (streaming and non-streaming use the same JSON shape).
        if let Some(candidates) = value.get("candidates").and_then(Value::as_array) {
            for candidate in candidates {
                if let Some(reason) = candidate.get("finishReason").and_then(Value::as_str) {
                    self.finish_reason = Some(reason.to_string());
                }
                if let Some(parts) = candidate
                    .pointer("/content/parts")
                    .and_then(Value::as_array)
                {
                    for part in parts {
                        if let Some(text) = part.get("text").and_then(Value::as_str) {
                            self.add_text(text);
                        }
                        if let Some(name) =
                            part.pointer("/functionCall/name").and_then(Value::as_str)
                        {
                            self.add_tool_call(name);
                        }
                    }
                }
            }
        }
    }

    fn extract_usage(&mut self, usage: &Value) {
        let input = usage
            .get("prompt_tokens")
            .or_else(|| usage.get("input_tokens"))
            .and_then(Value::as_i64);
        let output = usage
            .get("completion_tokens")
            .or_else(|| usage.get("output_tokens"))
            .and_then(Value::as_i64);
        if let Some(v) = input {
            self.prompt_tokens = Some(v);
        }
        if let Some(v) = output {
            self.completion_tokens = Some(v);
        }
    }

    fn add_text(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.output_chars += text.chars().count();
        let current = self.preview_text.chars().count();
        if current < PREVIEW_CAP_CHARS {
            let remaining = PREVIEW_CAP_CHARS - current;
            self.preview_text.extend(text.chars().take(remaining));
        }
    }

    fn add_tool_call(&mut self, name: &str) {
        if name.is_empty() {
            return;
        }
        if !self.tool_calls.iter().any(|existing| existing == name) {
            self.tool_calls.push(name.to_string());
        }
    }

    /// Provider-reported `(prompt_tokens, completion_tokens)` if available.
    pub fn usage(&self) -> (Option<i64>, Option<i64>) {
        (self.prompt_tokens, self.completion_tokens)
    }

    /// Number of output characters accumulated (text plus tool-call JSON).
    pub fn text_chars(&self) -> usize {
        self.output_chars
    }

    pub fn tool_calls(&self) -> Vec<String> {
        self.tool_calls.clone()
    }

    pub fn finish_reason(&self) -> Option<String> {
        self.finish_reason.clone()
    }

    pub fn model(&self) -> Option<String> {
        self.model.clone()
    }

    /// First `max_chars` characters of accumulated assistant text.
    pub fn preview(&self, max_chars: usize) -> String {
        self.preview_text.chars().take(max_chars).collect()
    }

    /// Final `(tokens_in, tokens_out, source)` using provider usage when present
    /// and character-based estimates otherwise.
    pub fn finalize(&self, request_body: &str) -> (i64, i64, UsageSource) {
        let est_in = estimate_tokens(request_body.chars().count());
        let est_out = estimate_tokens(self.output_chars);
        let tokens_in = self.prompt_tokens.unwrap_or(est_in).max(0);
        let tokens_out = self.completion_tokens.unwrap_or(est_out).max(0);
        let source = match (
            self.prompt_tokens.is_some(),
            self.completion_tokens.is_some(),
        ) {
            (true, true) => UsageSource::Provider,
            (false, false) => {
                if tokens_in == 0 && tokens_out == 0 {
                    UsageSource::None
                } else {
                    UsageSource::Estimated
                }
            }
            _ => UsageSource::Mixed,
        };
        (tokens_in, tokens_out, source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn estimate_rounds_up() {
        assert_eq!(estimate_tokens(0), 0);
        assert_eq!(estimate_tokens(1), 1);
        assert_eq!(estimate_tokens(4), 1);
        assert_eq!(estimate_tokens(5), 2);
        assert_eq!(estimate_tokens(4000), 1000);
    }

    #[test]
    fn openai_sse_usage_text_and_tools() {
        let mut p = UsageParser::new("openai");
        let chunks = [
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"lo\",\"tool_calls\":[{\"function\":{\"name\":\"fs.write\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500}}\n\n",
            "data: [DONE]\n\n",
        ];
        for c in chunks {
            // Split each chunk awkwardly to exercise line buffering.
            let bytes = c.as_bytes();
            p.feed(&bytes[..7]);
            p.feed(&bytes[7..]);
        }
        p.finish();
        assert_eq!(p.usage(), (Some(1000), Some(500)));
        assert_eq!(p.preview(100), "Hello");
        assert_eq!(p.tool_calls(), vec!["fs.write".to_string()]);
        assert_eq!(p.finish_reason().as_deref(), Some("tool_calls"));
        assert_eq!(p.model().as_deref(), Some("gpt-4o"));
        let (tin, tout, source) = p.finalize("{\"model\":\"gpt-4o\"}");
        assert_eq!((tin, tout), (1000, 500));
        assert_eq!(source, UsageSource::Provider);
    }

    #[test]
    fn anthropic_sse_parses_message_lifecycle() {
        let mut p = UsageParser::new("anthropic");
        let events = [
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-20250514\",\"usage\":{\"input_tokens\":120,\"output_tokens\":1}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"shell.exec\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"ls\\\"}\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"done\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":45}}\n\n",
        ];
        for e in events {
            p.feed(e.as_bytes());
        }
        assert_eq!(p.usage(), (Some(120), Some(45)));
        assert_eq!(p.tool_calls(), vec!["shell.exec".to_string()]);
        assert_eq!(p.preview(10), "done");
        assert_eq!(p.finish_reason().as_deref(), Some("tool_use"));
        assert_eq!(p.model().as_deref(), Some("claude-sonnet-4-20250514"));
    }

    #[test]
    fn gemini_sse_parses_usage_metadata() {
        let mut p = UsageParser::new("gemini");
        let events = [
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hi \"}],\"role\":\"model\"}}],\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":2},\"modelVersion\":\"gemini-2.5-flash\"}\r\n\r\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"there\",\"functionCall\":{\"name\":\"lookup\"}}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":7}}\r\n\r\n",
        ];
        for e in events {
            p.feed(e.as_bytes());
        }
        assert_eq!(p.usage(), (Some(10), Some(7)));
        assert_eq!(p.preview(50), "Hi there");
        assert_eq!(p.tool_calls(), vec!["lookup".to_string()]);
        assert_eq!(p.model().as_deref(), Some("gemini-2.5-flash"));
    }

    #[test]
    fn non_streaming_json_bodies_parse_usage() {
        let mut openai = UsageParser::new("openai");
        openai.feed_json(&json!({
            "model": "gpt-4o",
            "choices": [{"message": {"role": "assistant", "content": "All done"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 500}
        }));
        assert_eq!(openai.finalize(""), (1000, 500, UsageSource::Provider));
        assert_eq!(openai.preview(100), "All done");

        let mut anthropic = UsageParser::new("anthropic");
        anthropic.feed_json(&json!({
            "model": "claude-sonnet-4-20250514",
            "content": [{"type": "text", "text": "Hello"}, {"type": "tool_use", "name": "fs.read"}],
            "usage": {"input_tokens": 120, "output_tokens": 45},
            "stop_reason": "tool_use"
        }));
        assert_eq!(anthropic.usage(), (Some(120), Some(45)));
        assert_eq!(anthropic.tool_calls(), vec!["fs.read".to_string()]);
        assert_eq!(anthropic.preview(100), "Hello");

        let mut gemini = UsageParser::new("gemini");
        gemini.feed_json(&json!({
            "candidates": [{"content": {"parts": [{"text": "gem"}], "role": "model"}}],
            "usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 6}
        }));
        assert_eq!(gemini.usage(), (Some(4), Some(6)));
        assert_eq!(gemini.preview(100), "gem");
    }

    #[test]
    fn estimates_when_provider_omits_usage() {
        let mut p = UsageParser::new("openai");
        p.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"12345678\"}}]}\n\n");
        p.finish();
        let (tin, tout, source) = p.finalize("1234567890123456"); // 16 chars => 4 tokens
        assert_eq!(tin, 4);
        assert_eq!(tout, 2);
        assert_eq!(source, UsageSource::Estimated);
        assert_eq!(p.usage(), (None, None));

        let empty = UsageParser::new("openai");
        let (tin, tout, source) = empty.finalize("");
        assert_eq!((tin, tout), (0, 0));
        assert_eq!(source, UsageSource::None);
    }

    #[test]
    fn responses_api_and_mixed_sources() {
        let mut p = UsageParser::new("openai");
        p.feed(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hello world\"}\n\n");
        p.feed(b"data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-4.1\",\"usage\":{\"input_tokens\":50,\"output_tokens\":5}}}\n\n");
        p.finish();
        assert_eq!(p.model().as_deref(), Some("gpt-4.1"));
        assert_eq!(p.usage(), (Some(50), Some(5)));
        assert_eq!(p.preview(100), "Hello world");

        let mut mixed = UsageParser::new("openai");
        mixed.feed_json(&json!({"usage": {"prompt_tokens": 12}}));
        mixed.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"abcdefgh\"}}]}\n\n");
        mixed.finish();
        let (tin, tout, source) = mixed.finalize("");
        assert_eq!((tin, tout), (12, 2));
        assert_eq!(source, UsageSource::Mixed);
    }
}
