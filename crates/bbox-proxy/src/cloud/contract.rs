// SPDX-License-Identifier: Apache-2.0
//! Wire contract for the strict BLACKBOX cloud v2 integration.
//!
//! This file is documentation, not a second implementation. The executable
//! definitions live in `v2.rs` and `archive.rs`; this module is intended to be
//! the single place a reviewer can compare against the cloud contract.

/// Sync request (`POST /v1/sync/session`):
///
/// ```text
/// {
///   "idempotency_key": "<hex sha256>",
///   "session": {
///     "id", "harness", "cwd", "started_at", "ended_at",
///     "total_tokens_in", "total_tokens_out", "total_cost_usd",
///     "redacted_count", "chain_valid", "chain_head"
///   },
///   "events_count": <u64>,
///   "summary": { small redacted counters only },
///   "events": [<redacted EventRecord>, ...],
///   "events_digest": "<hex sha256>",
///   "integrity": {
///     "schema": "blackbox.sync.v2",
///     "chain_head": "<hex sha256>",
///     "events_digest": "<hex sha256>",
///     "event_count": <u64>,
///     "archive": null | {
///       "schema": "blackbox.archive.v1",
///       "algorithm": "AES-256-GCM",
///       "key_id": "<hex sha256(raw AES key)>",
///       "nonce": "<base64 12 bytes>",
///       "ciphertext_sha256": "<hex sha256>",
///       "ciphertext_bytes": <u64>,
///       "plaintext_sha256": "<hex sha256>",
///       "plaintext_bytes": <u64>
///     }
///   }
/// }
/// ```
///
/// `events_digest = sha256(concat(seq|ts_ms|kind|prev_hash|event_hash|payload_json\n))`
/// over the events in ascending sequence order. `payload_json` is the exact
/// already-DLP-redacted JSON string stored in the ledger.
///
/// Headers: `Authorization: Bearer <token>`, `x-blackbox-timestamp` (UNIX
/// seconds), `x-blackbox-signature = hex(HMAC-SHA256(token, timestamp + "." +
/// rawBody))`, and `x-blackbox-idempotency-key` equal to the body's key.
///
/// Sync idempotency: `sha256("sync\n" + session_id + "\n" + events_digest +
/// "\n" + (plaintext_sha256 or "no-archive"))`.
///
/// Archive envelope (`PUT` to the returned upload URL):
///
/// ```text
/// {
///   "schema": "blackbox.archive.v1",
///   "algorithm": "AES-256-GCM",
///   "key_id": "<hex sha256(raw AES key)>",
///   "nonce": "<base64 12 bytes>",
///   "ciphertext_sha256": "<hex sha256(ciphertext || tag)>",
///   "ciphertext_bytes": <u64>,
///   "plaintext_sha256": "<hex sha256>",
///   "plaintext_bytes": <u64>,
///   "ciphertext": "<base64(ciphertext || 16-byte GCM tag)>",
///   "session_id": "<session id>",
///   "created_at_ms": <unix ms>
/// }
/// ```
///
/// The plaintext is a JSON document with
/// `schema = "blackbox.archive-plaintext.v1"`, the same session/summary
/// objects as sync, `events_count`, `events_digest`, and the redacted `events`
/// array. The key is read only from `BBOX_CLOUD_ARCHIVE_KEY` (base64, exactly 32
/// bytes) and is never sent. `key_id` is `sha256(raw key)`.
///
/// Archive headers: bearer token, `x-blackbox-idempotency-key`,
/// `x-blackbox-timestamp`, `x-blackbox-signature =
/// hex(HMAC-SHA256(token, timestamp + "." + idempotency_key + "." +
/// rawBody))`, and `x-blackbox-ciphertext-sha256`.
///
/// Archive idempotency: `sha256("archive\n" + session_id + "\n" +
/// ciphertext_sha256)`.
///
/// Receipts (`receipt` in sync, archive and reconcile responses) are signed
/// over the exact UTF-8 payload:
///
/// ```text
/// blackbox.cloud.receipt.v1
/// {receipt_id}
/// {kind}
/// {org_id}
/// {session_id}
/// {idempotency_key}
/// {key_id}
/// {created_at_ms}
/// {events_digest or ""}
/// {chain_head or ""}
/// {event_count}
/// {ciphertext_sha256 or ""}
/// {plaintext_sha256 or ""}
/// ```
///
/// `key_id = sha256(raw Ed25519 public key bytes)`. The client requires the
/// public key pinned by `BBOX_CLOUD_POLICY_PUBLIC_KEY` or `--public-key`,
/// verifies the key ID, payload, and signature, then checks every expected
/// tenant/session/idempotency/digest field.
//!
//! Outbox layout (deterministic, under `BBOX_HOME`):
//!
//! ```text
//! cloud-outbox/<session-id>/sync.json
//! cloud-outbox/<session-id>/sync-response.json
//! cloud-outbox/<session-id>/archive.json
//! cloud-outbox/<session-id>/archive-response.json
//! cloud-outbox/<session-id>/reconcile.json
//! ```