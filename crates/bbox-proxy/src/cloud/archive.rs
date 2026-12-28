// SPDX-License-Identifier: Apache-2.0
//! Strict v2 encrypted archive envelopes and deterministic local outbox.
//!
//! The archive key is *local only*: it is read from `BBOX_CLOUD_ARCHIVE_KEY`
//! (base64, exactly 32 bytes) and is never included in an upload. The only key
//! material sent to the cloud is the non-secret `key_id`, defined as
//! `sha256(raw_aes_256_key)` in lowercase hex.
//!
//! Plaintext is a compact JSON document with schema
//! `blackbox.archive-plaintext.v1` containing the session summary, the full
//! redacted `EventRecord` array, and `events_digest`. Ciphertext is
//! `AES-256-GCM(ciphertext || 16-byte tag)` with a fresh random 96-bit nonce.

use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bbox_core::{now_ms, sha256_hex, EventRecord};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use super::v2::{decode_base64, CloudError, SyncSession, SyncSummary};

pub const ARCHIVE_SCHEMA: &str = "blackbox.archive.v1";
pub const ARCHIVE_PLAINTEXT_SCHEMA: &str = "blackbox.archive-plaintext.v1";
pub const ARCHIVE_ALGORITHM: &str = "AES-256-GCM";
pub const ARCHIVE_KEY_ENV: &str = "BBOX_CLOUD_ARCHIVE_KEY";

/// Local AES-256 archive key. The raw bytes are zeroized on drop.
pub struct ArchiveKey {
    raw: Zeroizing<[u8; 32]>,
    key_id: String,
}

impl std::fmt::Debug for ArchiveKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl ArchiveKey {
    /// Read and validate `BBOX_CLOUD_ARCHIVE_KEY` (base64, exactly 32 bytes).
    pub fn from_env() -> Result<Self, CloudError> {
        let value = std::env::var(ARCHIVE_KEY_ENV).map_err(|_| {
            CloudError::Config(format!(
                "{ARCHIVE_KEY_ENV} is required for archive encryption (base64, 32 bytes)"
            ))
        })?;
        Self::from_base64(value.trim())
    }

    pub fn from_base64(value: &str) -> Result<Self, CloudError> {
        if value.is_empty() {
            return Err(CloudError::Config(format!(
                "{ARCHIVE_KEY_ENV} must be base64 for exactly 32 bytes"
            )));
        }
        let decoded = decode_base64(value).map_err(|_| {
            CloudError::Config(format!(
                "{ARCHIVE_KEY_ENV} must be base64 for exactly 32 bytes"
            ))
        })?;
        let raw: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
            CloudError::Config(format!("{ARCHIVE_KEY_ENV} must decode to exactly 32 bytes"))
        })?;
        let key_id = sha256_hex(&raw);
        Ok(Self {
            raw: Zeroizing::new(raw),
            key_id,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

/// Archive metadata embedded in the strict sync body. It deliberately contains
/// no ciphertext and no key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveIntegrity {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub nonce: String,
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: u64,
    pub plaintext_sha256: String,
    pub plaintext_bytes: u64,
}

/// On-disk/upload envelope. `ciphertext` is base64 of `ciphertext || tag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEnvelope {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub nonce: String,
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: u64,
    pub plaintext_sha256: String,
    pub plaintext_bytes: u64,
    pub ciphertext: String,
    pub session_id: String,
    pub created_at_ms: i64,
}

impl ArchiveEnvelope {
    pub fn integrity(&self) -> ArchiveIntegrity {
        ArchiveIntegrity {
            schema: self.schema.clone(),
            algorithm: self.algorithm.clone(),
            key_id: self.key_id.clone(),
            nonce: self.nonce.clone(),
            ciphertext_sha256: self.ciphertext_sha256.clone(),
            ciphertext_bytes: self.ciphertext_bytes,
            plaintext_sha256: self.plaintext_sha256.clone(),
            plaintext_bytes: self.plaintext_bytes,
        }
    }

    /// Verify the envelope's own hashes and sizes. With the local key this also
    /// decrypts and verifies the plaintext hash and the AES-GCM tag.
    pub fn verify(&self, key: Option<&ArchiveKey>) -> Result<(), CloudError> {
        if self.schema != ARCHIVE_SCHEMA {
            return Err(CloudError::Verification(format!(
                "unsupported archive schema `{}`",
                self.schema
            )));
        }
        if self.algorithm != ARCHIVE_ALGORITHM {
            return Err(CloudError::Verification(format!(
                "unsupported archive algorithm `{}`",
                self.algorithm
            )));
        }
        if self.key_id.len() != 64
            || !self
                .key_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(CloudError::Verification(
                "archive key_id must be 64 lowercase hex characters".to_string(),
            ));
        }
        let nonce = decode_base64(&self.nonce)?;
        if nonce.len() != 12 {
            return Err(CloudError::Verification(
                "archive nonce must be 12 bytes".to_string(),
            ));
        }
        let ciphertext = decode_base64(&self.ciphertext)?;
        if ciphertext.len() < 16 {
            return Err(CloudError::Verification(
                "archive ciphertext is shorter than the AES-GCM tag".to_string(),
            ));
        }
        if self.ciphertext_bytes < 16 {
            return Err(CloudError::Verification(
                "archive ciphertext_bytes is shorter than the AES-GCM tag".to_string(),
            ));
        }
        if self.plaintext_bytes.checked_add(16) != Some(self.ciphertext_bytes) {
            return Err(CloudError::Verification(
                "archive byte lengths are inconsistent with AES-256-GCM".to_string(),
            ));
        }
        if ciphertext.len() as u64 != self.ciphertext_bytes {
            return Err(CloudError::Verification(
                "archive ciphertext length does not match envelope".to_string(),
            ));
        }
        let actual_ciphertext_hash = sha256_hex(&ciphertext);
        if actual_ciphertext_hash != self.ciphertext_sha256 {
            return Err(CloudError::Verification(
                "archive ciphertext SHA-256 mismatch (outbox envelope was tampered)".to_string(),
            ));
        }
        if let Some(key) = key {
            if key.key_id() != self.key_id {
                return Err(CloudError::Verification(
                    "archive key does not match the saved envelope key_id".to_string(),
                ));
            }
            self.decrypt(key)?;
        }
        Ok(())
    }

    /// Decrypt and verify the plaintext hash. Fails closed on tag/key/hash
    /// mismatch. Never returns ciphertext or key material to callers.
    pub fn decrypt(&self, key: &ArchiveKey) -> Result<Vec<u8>, CloudError> {
        if key.key_id() != self.key_id {
            return Err(CloudError::Verification(
                "archive key_id mismatch".to_string(),
            ));
        }
        let nonce = decode_base64(&self.nonce)?;
        let nonce: [u8; 12] = nonce
            .as_slice()
            .try_into()
            .map_err(|_| CloudError::Verification("archive nonce must be 12 bytes".to_string()))?;
        let ciphertext = decode_base64(&self.ciphertext)?;
        let cipher = Aes256Gcm::new_from_slice(&key.raw[..])
            .map_err(|_| CloudError::Config("invalid AES-256 key".to_string()))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
            .map_err(|_| {
                CloudError::Verification(
                    "archive AES-256-GCM authentication failed (wrong key or tampering)"
                        .to_string(),
                )
            })?;
        if plaintext.len() as u64 != self.plaintext_bytes {
            return Err(CloudError::Verification(
                "archive plaintext length does not match envelope".to_string(),
            ));
        }
        if sha256_hex(&plaintext) != self.plaintext_sha256 {
            return Err(CloudError::Verification(
                "archive plaintext SHA-256 mismatch".to_string(),
            ));
        }
        Ok(plaintext)
    }
}

/// Deterministic archive idempotency key:
/// `sha256("archive\n" + session_id + "\n" + ciphertext_sha256)`.
pub fn archive_idempotency_key(session_id: &str, ciphertext_sha256: &str) -> String {
    sha256_hex(format!("archive\n{session_id}\n{ciphertext_sha256}").as_bytes())
}

/// Build the redacted archive plaintext. Only ledger events (which are already
/// DLP-redacted by the recording path) and session metadata are included; raw
/// approval payloads and unredacted request/response bodies are never read.
pub fn build_archive_plaintext(
    session: &SyncSession,
    summary: &SyncSummary,
    events: &[EventRecord],
    events_digest: &str,
) -> Result<Vec<u8>, CloudError> {
    let value = json!({
        "schema": ARCHIVE_PLAINTEXT_SCHEMA,
        "session": session,
        "summary": summary,
        "events_count": events.len() as i64,
        "events_digest": events_digest,
        "events": events,
    });
    Ok(serde_json::to_vec(&value)?)
}

/// Encrypt a new envelope with a fresh random nonce and current timestamp.
pub fn encrypt_archive(
    plaintext: &[u8],
    session_id: &str,
    key: &ArchiveKey,
) -> Result<ArchiveEnvelope, CloudError> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| CloudError::Crypto(format!("cannot generate archive nonce: {e}")))?;
    encrypt_archive_with_nonce(plaintext, session_id, key, nonce, now_ms())
}

/// Deterministic encryption helper used by tests and by outbox reuse logic.
pub fn encrypt_archive_with_nonce(
    plaintext: &[u8],
    session_id: &str,
    key: &ArchiveKey,
    nonce: [u8; 12],
    created_at_ms: i64,
) -> Result<ArchiveEnvelope, CloudError> {
    let cipher = Aes256Gcm::new_from_slice(&key.raw[..])
        .map_err(|_| CloudError::Config("invalid AES-256 key".to_string()))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| CloudError::Crypto("AES-256-GCM encryption failed".to_string()))?;
    Ok(ArchiveEnvelope {
        schema: ARCHIVE_SCHEMA.to_string(),
        algorithm: ARCHIVE_ALGORITHM.to_string(),
        key_id: key.key_id().to_string(),
        nonce: BASE64.encode(nonce),
        ciphertext_sha256: sha256_hex(&ciphertext),
        ciphertext_bytes: ciphertext.len() as u64,
        plaintext_sha256: sha256_hex(plaintext),
        plaintext_bytes: plaintext.len() as u64,
        ciphertext: BASE64.encode(ciphertext),
        session_id: session_id.to_string(),
        created_at_ms,
    })
}

// ---------------------------------------------------------------------------
// Deterministic outbox: <BBOX_HOME>/cloud-outbox/<session-id>/
// ---------------------------------------------------------------------------

pub fn cloud_outbox_dir(home: &Path) -> PathBuf {
    home.join("cloud-outbox")
}

fn safe_session_component(session_id: &str) -> Result<&str, CloudError> {
    if session_id.is_empty()
        || session_id.len() > 128
        || !session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || session_id == "."
        || session_id == ".."
    {
        return Err(CloudError::Config(format!(
            "session id `{session_id}` cannot be used in the cloud outbox path"
        )));
    }
    Ok(session_id)
}

pub fn session_outbox_dir(home: &Path, session_id: &str) -> Result<PathBuf, CloudError> {
    Ok(cloud_outbox_dir(home).join(safe_session_component(session_id)?))
}

pub fn sync_body_path(home: &Path, session_id: &str) -> Result<PathBuf, CloudError> {
    Ok(session_outbox_dir(home, session_id)?.join("sync.json"))
}

pub fn sync_response_path(home: &Path, session_id: &str) -> Result<PathBuf, CloudError> {
    Ok(session_outbox_dir(home, session_id)?.join("sync-response.json"))
}

pub fn archive_path(home: &Path, session_id: &str) -> Result<PathBuf, CloudError> {
    Ok(session_outbox_dir(home, session_id)?.join("archive.json"))
}

pub fn archive_response_path(home: &Path, session_id: &str) -> Result<PathBuf, CloudError> {
    Ok(session_outbox_dir(home, session_id)?.join("archive-response.json"))
}

pub fn reconcile_path(home: &Path, session_id: &str) -> Result<PathBuf, CloudError> {
    Ok(session_outbox_dir(home, session_id)?.join("reconcile.json"))
}

pub fn write_outbox_bytes(path: &Path, bytes: &[u8]) -> Result<(), CloudError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    bbox_core::hash::write_atomic(path, bytes)?;
    Ok(())
}

pub fn read_outbox_bytes(path: &Path) -> Result<Option<Vec<u8>>, CloudError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CloudError::Io(e)),
    }
}

pub fn save_archive_envelope(
    home: &Path,
    envelope: &ArchiveEnvelope,
) -> Result<(PathBuf, Vec<u8>), CloudError> {
    let path = archive_path(home, &envelope.session_id)?;
    let bytes = serde_json::to_vec(envelope)?;
    write_outbox_bytes(&path, &bytes)?;
    Ok((path, bytes))
}

pub fn load_archive_envelope(
    home: &Path,
    session_id: &str,
) -> Result<Option<(ArchiveEnvelope, Vec<u8>)>, CloudError> {
    let path = archive_path(home, session_id)?;
    let Some(bytes) = read_outbox_bytes(&path)? else {
        return Ok(None);
    };
    let envelope: ArchiveEnvelope = serde_json::from_slice(&bytes).map_err(|e| {
        CloudError::InvalidResponse(format!(
            "saved archive envelope {} is invalid JSON: {e}",
            path.display()
        ))
    })?;
    if envelope.session_id != session_id {
        return Err(CloudError::Verification(format!(
            "saved archive envelope belongs to session `{}`, not `{session_id}`",
            envelope.session_id
        )));
    }
    Ok(Some((envelope, bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_key_id_and_idempotency_are_deterministic() {
        let key = ArchiveKey::from_base64(&BASE64.encode([7u8; 32])).unwrap();
        assert_eq!(key.key_id(), sha256_hex(&[7u8; 32]));
        assert_eq!(
            archive_idempotency_key("s_test", "abc"),
            sha256_hex(b"archive\ns_test\nabc")
        );
    }

    #[test]
    fn encryption_binds_hashes_and_detects_tampering() {
        let key = ArchiveKey::from_base64(&BASE64.encode([3u8; 32])).unwrap();
        let envelope = encrypt_archive_with_nonce(
            br#"{"schema":"blackbox.archive-plaintext.v1"}"#,
            "s_test",
            &key,
            [9u8; 12],
            1_700_000_000_000,
        )
        .unwrap();
        envelope.verify(Some(&key)).unwrap();
        assert_eq!(
            envelope.plaintext_sha256,
            sha256_hex(br#"{"schema":"blackbox.archive-plaintext.v1"}"#)
        );
        assert_ne!(envelope.ciphertext_sha256, envelope.plaintext_sha256);
        assert_eq!(envelope.ciphertext_bytes, 16 + 42);

        let mut tampered = envelope.clone();
        let mut raw = BASE64.decode(&tampered.ciphertext).unwrap();
        raw[0] ^= 1;
        tampered.ciphertext = BASE64.encode(raw);
        assert!(tampered.verify(None).is_err());

        let mut wrong_key_envelope = envelope.clone();
        let wrong_key = ArchiveKey::from_base64(&BASE64.encode([4u8; 32])).unwrap();
        wrong_key_envelope.key_id = wrong_key.key_id().to_string();
        assert!(wrong_key_envelope.verify(Some(&wrong_key)).is_err());

        let mut tampered_with_new_hash = envelope.clone();
        let mut raw = BASE64.decode(&tampered_with_new_hash.ciphertext).unwrap();
        raw[0] ^= 1;
        tampered_with_new_hash.ciphertext = BASE64.encode(&raw);
        tampered_with_new_hash.ciphertext_sha256 = sha256_hex(&raw);
        assert!(tampered_with_new_hash.verify(Some(&key)).is_err());
    }
}
