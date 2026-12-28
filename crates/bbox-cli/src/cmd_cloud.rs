// SPDX-License-Identifier: Apache-2.0
//! `bbox cloud` — strict v2 policy, sync, encrypted archive and reconciliation.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use bbox_core::Ledger;
use bbox_proxy::cloud::archive::{
    archive_idempotency_key, archive_response_path, build_archive_plaintext, cloud_outbox_dir,
    encrypt_archive, load_archive_envelope, read_outbox_bytes, reconcile_path,
    save_archive_envelope, sync_body_path, sync_response_path, write_outbox_bytes,
};
use bbox_proxy::cloud::{
    ArchiveEnvelope, ArchiveKey, CloudV2Client, CloudV2Config, SyncRequest, POLICY_SCHEMA,
};
use serde_json::json;

use crate::helpers::open_default_ledger;
use crate::{
    CloudArchiveArgs, CloudArgs, CloudCmd, CloudPolicyCmd, CloudPolicyFetchArgs,
    CloudReconcileArgs, CloudSyncArgs,
};

fn client(args: &CloudArgs) -> Result<CloudV2Client> {
    let cfg = CloudV2Config::from_env(args.public_key.as_deref())?;
    Ok(CloudV2Client::new(cfg)?)
}

fn open_session(reference: &str) -> Result<(PathBuf, Ledger, String)> {
    let (home, ledger) = open_default_ledger()?;
    let session = ledger.resolve_session(Some(reference))?;
    Ok((home, ledger, session.id))
}

fn load_saved_sync(home: &Path, session_id: &str) -> Result<Option<(SyncRequest, Vec<u8>)>> {
    let path = sync_body_path(home, session_id)?;
    let Some(bytes) = read_outbox_bytes(&path)? else {
        return Ok(None);
    };
    let request: SyncRequest = serde_json::from_slice(&bytes)
        .with_context(|| format!("saved sync body {} is invalid", path.display()))?;
    if request.session.id != session_id {
        bail!(
            "saved sync body belongs to session `{}`, not `{session_id}`",
            request.session.id
        );
    }
    request.verify_self_consistency()?;
    Ok(Some((request, bytes)))
}

fn save_sync(home: &Path, request: &SyncRequest) -> Result<Vec<u8>> {
    request.verify_self_consistency()?;
    let bytes = serde_json::to_vec(request)?;
    write_outbox_bytes(&sync_body_path(home, &request.session.id)?, &bytes)?;
    Ok(bytes)
}

fn ensure_saved_sync_matches_ledger(
    ledger: &Ledger,
    session_id: &str,
    request: &SyncRequest,
) -> Result<()> {
    let stats = ledger.session_stats(session_id)?;
    let events = ledger.list_events(session_id, None)?;
    let digest = bbox_proxy::cloud::v2::events_digest(&events);
    let expected_session = bbox_proxy::cloud::SyncSession {
        id: stats.session.id.clone(),
        harness: stats.session.harness.clone(),
        cwd: stats.session.cwd.clone(),
        started_at: stats.session.started_at,
        ended_at: stats.session.ended_at,
        status: stats.session.status.clone(),
        total_tokens_in: stats.session.total_tokens_in,
        total_tokens_out: stats.session.total_tokens_out,
        total_cost_usd: stats.session.total_cost_usd,
        policy_hash: stats.session.policy_hash.clone(),
        redacted_count: stats.redacted_count,
        chain_valid: stats.chain.valid,
        chain_head: stats.chain.head_hash.clone(),
    };
    let expected_summary = bbox_proxy::cloud::SyncSummary {
        events_count: stats.events_count,
        llm_calls: stats.llm_calls,
        tool_calls: stats.tool_calls,
        redacted_count: stats.redacted_count,
        chain_valid: stats.chain.valid,
        chain_head: stats.chain.head_hash.clone(),
        policy_hash: stats.session.policy_hash.clone(),
    };
    if !stats.chain.valid
        || request.session != expected_session
        || request.summary != expected_summary
        || request.events_count != stats.events_count
        || events != request.events
        || digest != request.events_digest
    {
        bail!(
            "local ledger has changed since the saved sync body; rerun with --refresh to create a new strict v2 sync"
        );
    }
    Ok(())
}

fn ensure_archive(
    home: &Path,
    ledger: &Ledger,
    session_id: &str,
    key: &ArchiveKey,
    refresh: bool,
) -> Result<Option<(ArchiveEnvelope, Vec<u8>)>> {
    let stats = ledger.session_stats(session_id)?;
    let events = ledger.list_events(session_id, None)?;
    let session = bbox_proxy::cloud::SyncSession {
        id: stats.session.id.clone(),
        harness: stats.session.harness.clone(),
        cwd: stats.session.cwd.clone(),
        started_at: stats.session.started_at,
        ended_at: stats.session.ended_at,
        status: stats.session.status.clone(),
        total_tokens_in: stats.session.total_tokens_in,
        total_tokens_out: stats.session.total_tokens_out,
        total_cost_usd: stats.session.total_cost_usd,
        policy_hash: stats.session.policy_hash.clone(),
        redacted_count: stats.redacted_count,
        chain_valid: stats.chain.valid,
        chain_head: stats.chain.head_hash.clone(),
    };
    let summary = bbox_proxy::cloud::SyncSummary {
        events_count: stats.events_count,
        llm_calls: stats.llm_calls,
        tool_calls: stats.tool_calls,
        redacted_count: stats.redacted_count,
        chain_valid: stats.chain.valid,
        chain_head: stats.chain.head_hash.clone(),
        policy_hash: stats.session.policy_hash.clone(),
    };
    let digest = bbox_proxy::cloud::v2::events_digest(&events);
    let plaintext = build_archive_plaintext(&session, &summary, &events, &digest)?;

    if !refresh {
        if let Some((envelope, raw)) = load_archive_envelope(home, session_id)? {
            envelope.verify(Some(key))?;
            if envelope.plaintext_sha256 != bbox_core::sha256_hex(&plaintext) {
                bail!(
                    "saved archive no longer matches the ledger; rerun with --refresh-archive to intentionally rotate it"
                );
            }
            return Ok(Some((envelope, raw)));
        }
    }
    let envelope = encrypt_archive(&plaintext, session_id, key)?;
    let (_, raw) = save_archive_envelope(home, &envelope)?;
    Ok(Some((envelope, raw)))
}

async fn fetch_policy(args: CloudArgs, cmd: CloudPolicyFetchArgs) -> Result<i32> {
    let client = client(&args)?;
    let verified = client.fetch_policy().await?;
    let output = json!({
        "verified": true,
        "schema": POLICY_SCHEMA,
        "org_id": verified.envelope.org_id,
        "version": verified.envelope.version,
        "created_at": verified.envelope.created_at,
        "algorithm": verified.envelope.algorithm,
        "public_key": verified.envelope.public_key,
        "key_id": verified.key_id,
        "sha256": verified.envelope.sha256,
        "signature": verified.envelope.signature,
        "payload_sha256": verified.payload_sha256,
        "yaml": verified.envelope.yaml,
        "policy_json": verified.policy_json,
    });
    let text = serde_json::to_string_pretty(&output)?;
    if let Some(path) = cmd.out {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(&path, format!("{text}\n"))
            .with_context(|| format!("cannot write {}", path.display()))?;
        println!(
            "verified policy {} v{} (sha256 {}, key {}) -> {}",
            verified.envelope.org_id,
            verified.envelope.version,
            &verified.payload_sha256[..16],
            &verified.key_id[..16],
            path.display()
        );
    } else {
        println!("{text}");
    }
    Ok(0)
}

async fn sync(args: CloudArgs, cmd: CloudSyncArgs) -> Result<i32> {
    let (home, ledger, session_id) = open_session(&cmd.session)?;
    let client = client(&args)?;
    // Validate the required export before creating or modifying archive state.
    let source_export =
        bbox_proxy::cloud::v2::load_source_export(&cmd.export, &ledger, &session_id)?;
    let archive_key = if cmd.archive || cmd.refresh_archive {
        Some(ArchiveKey::from_env()?)
    } else {
        None
    };
    let archive = if let Some(key) = &archive_key {
        ensure_archive(&home, &ledger, &session_id, key, cmd.refresh_archive)?
    } else {
        None
    };
    if let Some((envelope, _)) = &archive {
        if let Some(key) = &archive_key {
            envelope.verify(Some(key))?;
        }
    }

    let saved = load_saved_sync(&home, &session_id)?;
    let request = match saved {
        Some((request, _)) if !cmd.refresh => {
            ensure_saved_sync_matches_ledger(&ledger, &session_id, &request)?;
            if request.integrity.source_export != source_export {
                bail!("saved sync source export differs from --export; rerun with --refresh");
            }
            let saved_archive = request.integrity.archive.as_ref();
            match (&archive, saved_archive) {
                (Some((envelope, _)), Some(descriptor))
                    if descriptor == &envelope.integrity() =>
                {
                    request
                }
                (None, None) => request,
                (Some(_), Some(_)) => bail!(
                    "saved sync body and local archive differ; rerun with --refresh --refresh-archive"
                ),
                (Some(_), None) => bail!(
                    "saved sync body has no archive descriptor; rerun with --refresh"
                ),
                (None, Some(_)) => bail!(
                    "saved sync body requires an archive; rerun with --archive or --refresh"
                ),
            }
        }
        _ => {
            let request = bbox_proxy::cloud::v2::build_sync_request(
                &ledger,
                &session_id,
                archive.as_ref().map(|(envelope, _)| envelope),
                &source_export,
            )?;
            save_sync(&home, &request)?;
            request
        }
    };

    let (response, response_bytes) = client.sync(&request).await?;
    write_outbox_bytes(&sync_response_path(&home, &session_id)?, &response_bytes)?;

    let mut archive_result = None;
    if let Some((envelope, raw_envelope)) = &archive {
        let upload_url = response.archive_upload_url.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "sync receipt verified, but cloud returned no archive_upload_url; run `bbox cloud reconcile --session {}`",
                session_id
            )
        })?;
        let (upload_response, upload_bytes) = client
            .upload_archive(
                upload_url,
                response.expires_at,
                envelope,
                raw_envelope,
                archive_key.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("archive key is required to upload an encrypted archive")
                })?,
            )
            .await?;
        write_outbox_bytes(&archive_response_path(&home, &session_id)?, &upload_bytes)?;
        archive_result = Some(json!({
            "receipt_id": upload_response.receipt.receipt_id,
            "key_id": envelope.key_id,
            "ciphertext_sha256": envelope.ciphertext_sha256,
            "ciphertext_bytes": envelope.ciphertext_bytes,
            "plaintext_sha256": envelope.plaintext_sha256,
            "plaintext_bytes": envelope.plaintext_bytes,
            "retention": upload_response.retention(),
        }));
    }

    let output = json!({
        "verified": true,
        "sync": {
            "receipt_id": response.receipt.receipt_id,
            "org_id": response.receipt.org_id,
            "session_id": response.receipt.session_id,
            "idempotency_key": request.idempotency_key,
            "events_digest": request.events_digest,
            "chain_head": request.session.chain_head,
            "event_count": request.events_count,
        },
        "archive": archive_result,
        "outbox": cloud_outbox_dir(&home).join(&session_id),
    });
    if cmd.json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!(
            "sync verified: session {} receipt {} ({} events, digest {})",
            session_id,
            response.receipt.receipt_id,
            request.events_count,
            &request.events_digest[..16]
        );
        if let Some(archive) = output.get("archive").filter(|v| !v.is_null()) {
            println!(
                "archive verified: receipt {} ({} ciphertext bytes, key {})",
                archive["receipt_id"].as_str().unwrap_or("-"),
                archive["ciphertext_bytes"].as_u64().unwrap_or(0),
                archive["key_id"].as_str().unwrap_or("-")
            );
        }
        println!(
            "outbox: {}",
            cloud_outbox_dir(&home).join(&session_id).display()
        );
    }
    Ok(0)
}

async fn archive(args: CloudArgs, cmd: CloudArchiveArgs) -> Result<i32> {
    let (home, _ledger, session_id) = open_session(&cmd.session)?;
    let client = client(&args)?;
    let key = ArchiveKey::from_env()?;
    let Some((envelope, raw_envelope)) = load_archive_envelope(&home, &session_id)? else {
        bail!(
            "no saved archive envelope at {}; run `bbox cloud sync --session {} --archive` first",
            cloud_outbox_dir(&home).join(&session_id).display(),
            session_id
        );
    };
    envelope.verify(Some(&key))?;
    let mut upload_url = cmd.upload_url;
    let mut expires_at = None;
    if upload_url.is_none() {
        if let Some(bytes) = read_outbox_bytes(&sync_response_path(&home, &session_id)?)? {
            let response: bbox_proxy::cloud::SyncResponse =
                serde_json::from_slice(&bytes).context("saved sync response is invalid")?;
            let (request, _) = load_saved_sync(&home, &session_id)?.ok_or_else(|| {
                anyhow::anyhow!("saved sync response exists without its exact sync request")
            })?;
            client.verify_sync_response(&request, &response)?;
            let descriptor =
                request.integrity.archive.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("saved sync response has no archive descriptor")
                })?;
            if descriptor != &envelope.integrity() {
                bail!("saved sync archive descriptor does not match the saved envelope");
            }
            upload_url = response.archive_upload_url;
            expires_at = response.expires_at;
        }
    }
    if upload_url.is_none() {
        let (reconcile, bytes) = client.reconcile(&session_id).await?;
        let saved_sync = load_saved_sync(&home, &session_id)?.map(|(r, _)| r);
        client.verify_reconcile(
            &session_id,
            &reconcile,
            saved_sync.as_ref(),
            Some(&envelope),
        )?;
        write_outbox_bytes(&reconcile_path(&home, &session_id)?, &bytes)?;
        upload_url = reconcile.upload_url().map(str::to_string);
        expires_at = reconcile.expires_at();
    }
    let upload_url = upload_url.ok_or_else(|| {
        anyhow::anyhow!(
            "no archive upload URL is available; run `bbox cloud reconcile --session {}`",
            session_id
        )
    })?;
    let (response, response_bytes) = client
        .upload_archive(&upload_url, expires_at, &envelope, &raw_envelope, &key)
        .await?;
    write_outbox_bytes(&archive_response_path(&home, &session_id)?, &response_bytes)?;
    let output = json!({
        "verified": true,
        "receipt_id": response.receipt.receipt_id,
        "kind": response.receipt.kind,
        "session_id": response.receipt.session_id,
        "idempotency_key": archive_idempotency_key(&session_id, &envelope.ciphertext_sha256),
        "key_id": envelope.key_id,
        "ciphertext_sha256": envelope.ciphertext_sha256,
        "ciphertext_bytes": envelope.ciphertext_bytes,
        "plaintext_sha256": envelope.plaintext_sha256,
        "plaintext_bytes": envelope.plaintext_bytes,
        "retention": response.retention(),
    });
    if cmd.json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!(
            "archive upload verified: receipt {} ({} bytes, sha256 {})",
            response.receipt.receipt_id,
            envelope.ciphertext_bytes,
            &envelope.ciphertext_sha256[..16]
        );
    }
    Ok(0)
}

async fn reconcile(args: CloudArgs, cmd: CloudReconcileArgs) -> Result<i32> {
    let (home, _ledger, session_id) = open_session(&cmd.session)?;
    let client = client(&args)?;
    let saved_sync = load_saved_sync(&home, &session_id)?.map(|(r, _)| r);
    let archive = load_archive_envelope(&home, &session_id)?.map(|(e, _)| e);
    if let Some(envelope) = &archive {
        envelope.verify(None)?;
    }
    let (response, bytes) = client.reconcile(&session_id).await?;
    client.verify_reconcile(
        &session_id,
        &response,
        saved_sync.as_ref(),
        archive.as_ref(),
    )?;
    write_outbox_bytes(&reconcile_path(&home, &session_id)?, &bytes)?;
    let output = json!({
        "verified": true,
        "session_id": session_id,
        "status": response.status,
        "audit_status": response.audit_status,
        "archive_status": response.archive_status,
        "receipt_id": response
            .sync_receipt
            .as_ref()
            .or(response.receipt.as_ref())
            .map(|r| r.receipt_id.clone()),
        "archive_upload_url": response.upload_url(),
        "expires_at": response.expires_at(),
        "archive": response.archive,
    });
    if cmd.json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!(
            "reconcile verified: session {} status={} receipt={}",
            session_id,
            output["status"].as_str().unwrap_or("unknown"),
            output["receipt_id"].as_str().unwrap_or("none")
        );
        if let Some(url) = response.upload_url() {
            println!(
                "fresh archive upload URL available (expires {:?}): {url}",
                response.expires_at()
            );
        }
    }
    Ok(0)
}

pub async fn run(args: CloudArgs) -> Result<i32> {
    match &args.command {
        CloudCmd::Policy { command } => match command {
            CloudPolicyCmd::Fetch(cmd) => fetch_policy(args.clone(), cmd.clone()).await,
        },
        CloudCmd::Sync(cmd) => sync(args.clone(), cmd.clone()).await,
        CloudCmd::Archive(cmd) => archive(args.clone(), cmd.clone()).await,
        CloudCmd::Reconcile(cmd) => reconcile(args.clone(), cmd.clone()).await,
    }
}
