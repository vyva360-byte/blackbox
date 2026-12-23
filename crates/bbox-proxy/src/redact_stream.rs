// SPDX-License-Identifier: Apache-2.0
//! Event-boundary streaming DLP redactor.
//!
//! Upstream SSE streams deliver small JSON events (`data: {...}\n\n`). Secrets
//! can straddle TCP chunk boundaries, so this redactor buffers only until the
//! next complete SSE event boundary, redacts the complete event text and emits
//! it immediately. The final partial event is flushed by [`StreamRedactor::finish`].

use bbox_policy::Redaction;

/// Streaming redactor that holds at most one incomplete SSE event.
#[derive(Debug, Default)]
pub struct StreamRedactor {
    buffer: Vec<u8>,
}

impl StreamRedactor {
    pub fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    /// Feed a raw chunk. Complete events (terminated by `\n\n` or `\r\n\r\n`)
    /// are redacted with `redact` and returned in order. Incomplete trailing
    /// bytes stay buffered until the next chunk or [`Self::finish`].
    pub fn push<F>(&mut self, chunk: &[u8], mut redact: F) -> (Vec<u8>, Vec<Redaction>)
    where
        F: FnMut(&str) -> (String, Vec<Redaction>),
    {
        self.buffer.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut redactions = Vec::new();
        while let Some(end) = find_event_boundary(&self.buffer) {
            let segment: Vec<u8> = self.buffer.drain(..end).collect();
            process_segment(&segment, &mut redact, &mut out, &mut redactions);
        }
        (out, redactions)
    }

    /// Flush any buffered partial event (also redacted).
    pub fn finish<F>(&mut self, mut redact: F) -> (Vec<u8>, Vec<Redaction>)
    where
        F: FnMut(&str) -> (String, Vec<Redaction>),
    {
        let mut out = Vec::new();
        let mut redactions = Vec::new();
        if !self.buffer.is_empty() {
            let segment = std::mem::take(&mut self.buffer);
            process_segment(&segment, &mut redact, &mut out, &mut redactions);
        }
        (out, redactions)
    }

    /// Number of buffered (incomplete) bytes.
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }
}

fn process_segment<F>(
    segment: &[u8],
    redact: &mut F,
    out: &mut Vec<u8>,
    redactions: &mut Vec<Redaction>,
) where
    F: FnMut(&str) -> (String, Vec<Redaction>),
{
    match std::str::from_utf8(segment) {
        Ok(text) => {
            let (redacted, reds) = redact(text);
            out.extend_from_slice(redacted.as_bytes());
            redactions.extend(reds);
        }
        Err(_) => out.extend_from_slice(segment),
    }
}

/// Returns the index one past the earliest event boundary, if any.
fn find_event_boundary(buf: &[u8]) -> Option<usize> {
    let mut best: Option<usize> = None;
    if let Some(pos) = find_subslice(buf, b"\n\n") {
        best = Some(pos + 2);
    }
    if let Some(pos) = find_subslice(buf, b"\r\n\r\n") {
        let end = pos + 4;
        best = Some(match best {
            Some(existing) => existing.min(end),
            None => end,
        });
    }
    best
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_redact(text: &str) -> (String, Vec<Redaction>) {
        let secret = "sk_live_TEST_SECRET_1234567890";
        if let Some(pos) = text.find(secret) {
            let mut out = String::new();
            out.push_str(&text[..pos]);
            out.push_str("[REDACTED:STRIPE_KEY:deadbeef]");
            out.push_str(&text[pos + secret.len()..]);
            (
                out,
                vec![Redaction {
                    kind: "STRIPE_KEY".to_string(),
                    token: "[REDACTED:STRIPE_KEY:deadbeef]".to_string(),
                    sha8: "deadbeef".to_string(),
                }],
            )
        } else {
            (text.to_string(), Vec::new())
        }
    }

    #[test]
    fn single_event_split_across_chunks_is_redacted() {
        let mut r = StreamRedactor::new();
        let event = "data: {\"content\":\"key sk_live_TEST_SECRET_1234567890 end\"}\n\n";
        let (a, ra) = r.push(&event.as_bytes()[..17], fake_redact);
        assert!(a.is_empty());
        assert!(ra.is_empty());
        assert_eq!(r.buffered_len(), 17);
        let (b, rb) = r.push(&event.as_bytes()[17..], fake_redact);
        let out = String::from_utf8(b).unwrap();
        assert_eq!(rb.len(), 1);
        assert!(out.contains("[REDACTED:STRIPE_KEY:deadbeef]"));
        assert!(!out.contains("sk_live_TEST_SECRET"));
        assert!(out.ends_with("\n\n"));
        assert_eq!(r.buffered_len(), 0);
    }

    #[test]
    fn multiple_events_in_one_chunk_are_emitted_in_order() {
        let mut r = StreamRedactor::new();
        let chunk = "data: {\"n\":1}\n\ndata: {\"n\":2}\n\ndata: partial";
        let (out, reds) = r.push(chunk.as_bytes(), fake_redact);
        assert!(reds.is_empty());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "data: {\"n\":1}\n\ndata: {\"n\":2}\n\n"
        );
        assert_eq!(r.buffered_len(), "data: partial".len());
    }

    #[test]
    fn crlf_boundaries_are_supported() {
        let mut r = StreamRedactor::new();
        let (out, _) = r.push(b"data: {\"a\":1}\r\n\r\nrest", fake_redact);
        assert_eq!(String::from_utf8(out).unwrap(), "data: {\"a\":1}\r\n\r\n");
        assert_eq!(r.buffered_len(), 4);
    }

    #[test]
    fn finish_flushes_partial_event() {
        let mut r = StreamRedactor::new();
        let (out, _) = r.push(b"data: tail sk_live_TEST_SECRET_1234567890", fake_redact);
        assert!(out.is_empty());
        let (tail, reds) = r.finish(fake_redact);
        assert_eq!(reds.len(), 1);
        let text = String::from_utf8(tail).unwrap();
        assert!(text.contains("[REDACTED:STRIPE_KEY:deadbeef]"));
        assert_eq!(r.buffered_len(), 0);
    }

    #[test]
    fn invalid_utf8_passes_through() {
        let mut r = StreamRedactor::new();
        let (out, reds) = r.push(&[0xff, 0xfe, b'\n', b'\n'], fake_redact);
        assert_eq!(out, vec![0xff, 0xfe, b'\n', b'\n']);
        assert!(reds.is_empty());
    }
}
