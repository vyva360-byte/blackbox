// SPDX-License-Identifier: Apache-2.0
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::error::Result;

/// Genesis `prev_hash` for every session hash chain (64 zero characters).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Returns the genesis hash as an owned `String`.
pub fn genesis_hash() -> String {
    GENESIS_HASH.to_string()
}

/// Current UNIX time in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Lowercase hex SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Lowercase hex SHA-256 of a file, streamed in 64 KiB chunks.
pub fn sha256_file(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Deterministic event hash: `sha256(prev_hash || seq || ts_ms || kind || payload_json)`.
///
/// The parts are concatenated directly, exactly as specified by the BLACKBOX blueprint.
pub fn chain_event_hash(
    prev_hash: &str,
    seq: i64,
    ts_ms: i64,
    kind: &str,
    payload_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(seq.to_string().as_bytes());
    hasher.update(ts_ms.to_string().as_bytes());
    hasher.update(kind.as_bytes());
    hasher.update(payload_json.as_bytes());
    hex::encode(hasher.finalize())
}

/// First 8 characters of a hex digest (for compact display).
pub fn short_hash(hash: &str) -> String {
    hash.chars().take(8).collect()
}

static ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generate a collision-resistant local identifier such as `s_1a2b3c4d5e6f`.
pub fn gen_id(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let counter = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let raw = format!("{nanos}:{}:{counter}", std::process::id());
    let digest = sha256_hex(raw.as_bytes());
    let mut id = String::with_capacity(prefix.len() + 13);
    id.push_str(prefix);
    id.push('_');
    id.push_str(&digest[..12]);
    id
}

/// Write `bytes` to `path` atomically (temp file in the same directory + rename).
///
/// Used for lock-safe blob writes so readers never observe a partial file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", gen_id("w")));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn chain_hash_is_deterministic_and_sensitive() {
        let a = chain_event_hash(GENESIS_HASH, 1, 1000, "llm_call", "{}");
        let b = chain_event_hash(GENESIS_HASH, 1, 1000, "llm_call", "{}");
        let c = chain_event_hash(GENESIS_HASH, 1, 1000, "llm_call", "{\"x\":1}");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn ids_are_unique_and_prefixed() {
        let a = gen_id("s");
        let b = gen_id("s");
        assert_ne!(a, b);
        assert!(a.starts_with("s_"));
        assert_eq!(a.len(), 14);
    }
}
