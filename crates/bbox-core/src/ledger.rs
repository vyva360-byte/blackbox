// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::hash::{chain_event_hash, gen_id, now_ms, GENESIS_HASH};
use crate::types::{
    Approval, ApprovalKind, ChainStatus, EventRecord, FileSnapshot, FileVersion, NewApproval,
    NewEvent, Session, MAX_APPROVAL_RESPONSE_BYTES, SCHEMA_VERSION,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    harness TEXT NOT NULL,
    cwd TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at INTEGER,
    status TEXT NOT NULL,
    total_tokens_in INTEGER NOT NULL DEFAULT 0,
    total_tokens_out INTEGER NOT NULL DEFAULT 0,
    total_cost_usd REAL NOT NULL DEFAULT 0,
    policy_hash TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    provider TEXT,
    model TEXT,
    tool_name TEXT,
    payload_json TEXT NOT NULL,
    redacted_count INTEGER NOT NULL DEFAULT 0,
    decision TEXT NOT NULL DEFAULT 'allow',
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, seq);

CREATE TABLE IF NOT EXISTS chain_heads (
    session_id TEXT PRIMARY KEY,
    head_hash TEXT NOT NULL,
    event_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    summary TEXT NOT NULL,
    risk_reason TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    rule_name TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    decision TEXT,
    decided_by TEXT,
    decided_at_ms INTEGER,
    kind TEXT NOT NULL DEFAULT 'tool',
    response_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_approvals_session ON approvals(session_id, status);

CREATE TABLE IF NOT EXISTS file_snapshots (
    session_id TEXT NOT NULL,
    path TEXT NOT NULL,
    state_before TEXT NOT NULL,
    sha256_before TEXT,
    mode_before INTEGER,
    state_after TEXT,
    sha256_after TEXT,
    captured_at INTEGER NOT NULL,
    PRIMARY KEY (session_id, path)
);

CREATE TABLE IF NOT EXISTS file_versions (
    session_id TEXT NOT NULL,
    path TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    state TEXT NOT NULL,
    sha256 TEXT,
    mode INTEGER,
    PRIMARY KEY (session_id, path, ts_ms)
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

/// Aggregate counters for one session.
#[derive(Debug, Clone)]
pub struct SessionStats {
    pub session: Session,
    pub events_count: i64,
    pub llm_calls: i64,
    pub tool_calls: i64,
    pub redacted_count: i64,
    pub chain: ChainStatus,
}

/// SQLite WAL flight ledger at `<home>/ledger.db`.
pub struct Ledger {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for Ledger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ledger").field("path", &self.path).finish()
    }
}

impl Ledger {
    /// Open (or create) the ledger at `<home>/ledger.db` and run migrations.
    pub fn open(home: &Path) -> Result<Self> {
        std::fs::create_dir_all(home)?;
        let path = home.join("ledger.db");
        let conn = Connection::open(&path)?;
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;
        // Additive migrations keep existing local ledgers readable and
        // preserve their chain. Never destructively rewrite approval history.
        let approval_columns = conn
            .prepare("PRAGMA table_info(approvals)")?
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if !approval_columns.iter().any(|column| column == "kind") {
            conn.execute(
                "ALTER TABLE approvals ADD COLUMN kind TEXT NOT NULL DEFAULT 'tool'",
                [],
            )?;
        }
        if !approval_columns.iter().any(|column| column == "response_json") {
            conn.execute("ALTER TABLE approvals ADD COLUMN response_json TEXT", [])?;
        }
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![SCHEMA_VERSION],
        )?;
        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    /// Open the ledger at the default home (`BBOX_HOME` or `~/.blackbox`).
    pub fn open_default() -> Result<Self> {
        let home = crate::home::ensure_home()?;
        Self::open(&home)
    }

    pub fn db_path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Current SQLite journal mode (should be `wal`).
    pub fn journal_mode(&self) -> Result<String> {
        let conn = self.lock();
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        Ok(mode.to_ascii_lowercase())
    }

    /// Truncate the WAL file (useful before copying the database).
    pub fn checkpoint(&self) -> Result<()> {
        let conn = self.lock();
        let _: (i64, i64, i64) = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
        Ok(())
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.lock();
        let value = conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get::<_, String>(0)
            })
            .optional()?;
        Ok(value)
    }

    // ------------------------------------------------------------------
    // Sessions
    // ------------------------------------------------------------------

    /// Create a session if it does not exist, then return the stored row.
    pub fn create_session(
        &self,
        id: &str,
        harness: &str,
        cwd: &str,
        policy_hash: &str,
        started_at: Option<i64>,
    ) -> Result<Session> {
        let conn = self.lock();
        let started = started_at.unwrap_or_else(now_ms);
        conn.execute(
            "INSERT INTO sessions (id, harness, cwd, started_at, ended_at, status, policy_hash)
             VALUES (?1, ?2, ?3, ?4, NULL, 'active', ?5)
             ON CONFLICT(id) DO NOTHING",
            params![id, harness, cwd, started, policy_hash],
        )?;
        fetch_session(&conn, id)?.ok_or_else(|| CoreError::NotFound(format!("session {id}")))
    }

    /// End (or update) a session status. A halted session stays halted unless
    /// `status` is explicitly set to something else.
    pub fn end_session(&self, id: &str, status: &str, ended_at: Option<i64>) -> Result<()> {
        let conn = self.lock();
        let ts = ended_at.unwrap_or_else(now_ms);
        conn.execute(
            "UPDATE sessions SET status = ?2, ended_at = ?3 WHERE id = ?1",
            params![id, status, ts],
        )?;
        Ok(())
    }

    pub fn set_session_status(&self, id: &str, status: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE sessions SET status = ?2 WHERE id = ?1",
            params![id, status],
        )?;
        Ok(())
    }

    /// True when the session has been halted by an operator (`Deny & Halt`).
    pub fn session_halted(&self, id: &str) -> Result<bool> {
        let conn = self.lock();
        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM sessions WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(status.as_deref() == Some("halted"))
    }

    pub fn get_session(&self, id: &str) -> Result<Option<Session>> {
        let conn = self.lock();
        fetch_session(&conn, id)
    }

    pub fn latest_session(&self) -> Result<Option<Session>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, harness, cwd, started_at, ended_at, status, total_tokens_in,
                    total_tokens_out, total_cost_usd, policy_hash
             FROM sessions ORDER BY started_at DESC, id DESC LIMIT 1",
        )?;
        let mut rows = stmt.query_map([], row_to_session)?;
        match rows.next() {
            Some(Ok(s)) => Ok(Some(s)),
            Some(Err(e)) => Err(e.into()),
            None => Ok(None),
        }
    }

    pub fn list_sessions(&self, limit: usize) -> Result<Vec<Session>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, harness, cwd, started_at, ended_at, status, total_tokens_in,
                    total_tokens_out, total_cost_usd, policy_hash
             FROM sessions ORDER BY started_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], row_to_session)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Resolve a session reference: `latest` (or empty) picks the newest session.
    pub fn resolve_session(&self, reference: Option<&str>) -> Result<Session> {
        match reference {
            None | Some("") | Some("latest") => self
                .latest_session()?
                .ok_or_else(|| CoreError::NotFound("no sessions recorded yet".to_string())),
            Some(id) => self
                .get_session(id)?
                .ok_or_else(|| CoreError::NotFound(format!("session {id}"))),
        }
    }

    // ------------------------------------------------------------------
    // Events and hash chain
    // ------------------------------------------------------------------

    /// Append an event with deterministic SHA-256 hash chaining.
    ///
    /// Runs inside a `BEGIN IMMEDIATE` transaction so concurrent processes append
    /// sequentially. Updates session token/cost totals and the chain-head anchor.
    pub fn append_event(&self, ev: NewEvent) -> Result<EventRecord> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ts_ms = ev.ts_ms.unwrap_or_else(now_ms);
        let payload_json = serde_json::to_string(&ev.payload)?;

        let (prev_hash, next_seq): (String, i64) = tx.query_row(
            "SELECT
                COALESCE((SELECT event_hash FROM events WHERE session_id = ?1 ORDER BY seq DESC LIMIT 1), ?2),
                COALESCE((SELECT MAX(seq) FROM events), 0) + 1",
            params![ev.session_id, GENESIS_HASH],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let event_hash = chain_event_hash(&prev_hash, next_seq, ts_ms, &ev.kind, &payload_json);

        tx.execute(
            "INSERT INTO events (
                seq, session_id, ts_ms, kind, provider, model, tool_name, payload_json,
                redacted_count, decision, tokens_in, tokens_out, cost_usd, prev_hash, event_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                next_seq,
                ev.session_id,
                ts_ms,
                ev.kind,
                ev.provider,
                ev.model,
                ev.tool_name,
                payload_json,
                ev.redacted_count,
                ev.decision,
                ev.tokens_in,
                ev.tokens_out,
                ev.cost_usd,
                prev_hash,
                event_hash
            ],
        )?;

        tx.execute(
            "UPDATE sessions
             SET total_tokens_in = total_tokens_in + ?1,
                 total_tokens_out = total_tokens_out + ?2,
                 total_cost_usd = total_cost_usd + ?3
             WHERE id = ?4",
            params![ev.tokens_in, ev.tokens_out, ev.cost_usd, ev.session_id],
        )?;

        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM events WHERE session_id = ?1",
            params![ev.session_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO chain_heads (session_id, head_hash, event_count) VALUES (?1, ?2, ?3)
             ON CONFLICT(session_id) DO UPDATE SET head_hash = excluded.head_hash, event_count = excluded.event_count",
            params![ev.session_id, event_hash, count],
        )?;
        tx.commit()?;

        Ok(EventRecord {
            seq: next_seq,
            session_id: ev.session_id,
            ts_ms,
            kind: ev.kind,
            provider: ev.provider,
            model: ev.model,
            tool_name: ev.tool_name,
            payload_json,
            redacted_count: ev.redacted_count,
            decision: ev.decision,
            tokens_in: ev.tokens_in,
            tokens_out: ev.tokens_out,
            cost_usd: ev.cost_usd,
            prev_hash,
            event_hash,
        })
    }

    /// List events for a session in ascending `seq` order. With `last = Some(n)`
    /// only the newest `n` events are returned (still in ascending order).
    pub fn list_events(&self, session_id: &str, last: Option<usize>) -> Result<Vec<EventRecord>> {
        let conn = self.lock();
        match last {
            Some(n) => {
                let mut stmt = conn.prepare(
                    "SELECT * FROM (
                        SELECT seq, session_id, ts_ms, kind, provider, model, tool_name, payload_json,
                               redacted_count, decision, tokens_in, tokens_out, cost_usd, prev_hash, event_hash
                        FROM events WHERE session_id = ?1 ORDER BY seq DESC LIMIT ?2
                     ) ORDER BY seq ASC",
                )?;
                let rows = stmt.query_map(params![session_id, n as i64], row_to_event)?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT seq, session_id, ts_ms, kind, provider, model, tool_name, payload_json,
                            redacted_count, decision, tokens_in, tokens_out, cost_usd, prev_hash, event_hash
                     FROM events WHERE session_id = ?1 ORDER BY seq ASC",
                )?;
                let rows = stmt.query_map(params![session_id], row_to_event)?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            }
        }
    }

    /// Recent events across all sessions in ascending `seq` order (newest `limit`).
    pub fn recent_events(&self, limit: usize) -> Result<Vec<EventRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM (
                SELECT seq, session_id, ts_ms, kind, provider, model, tool_name, payload_json,
                       redacted_count, decision, tokens_in, tokens_out, cost_usd, prev_hash, event_hash
                FROM events ORDER BY seq DESC LIMIT ?1
             ) ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![limit as i64], row_to_event)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Verify the SHA-256 hash chain of one session.
    ///
    /// Detects modified payloads, broken links, re-ordering and truncated tails
    /// (via the `chain_heads` anchor written in the same transaction as each append).
    pub fn verify_chain(&self, session_id: &str) -> Result<ChainStatus> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT seq, session_id, ts_ms, kind, payload_json, prev_hash, event_hash
             FROM events WHERE session_id = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut last_hash = GENESIS_HASH.to_string();
        let mut count: i64 = 0;
        let mut error: Option<String> = None;

        for row in rows {
            let (seq, ts_ms, kind, payload_json, prev_hash, event_hash) = row?;
            count += 1;
            if error.is_none() {
                if prev_hash != expected_prev {
                    error = Some(format!(
                        "event #{} prev_hash does not link to the previous event",
                        seq
                    ));
                } else {
                    let recomputed = chain_event_hash(&prev_hash, seq, ts_ms, &kind, &payload_json);
                    if recomputed != event_hash {
                        error = Some(format!("event #{} hash mismatch (payload tampered)", seq));
                    }
                }
            }
            expected_prev = event_hash.clone();
            last_hash = event_hash;
        }

        if error.is_none() {
            let anchor: Option<(String, i64)> = conn
                .query_row(
                    "SELECT head_hash, event_count FROM chain_heads WHERE session_id = ?1",
                    params![session_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match anchor {
                Some((head, anchored_count)) => {
                    if anchored_count != count {
                        error = Some(format!(
                            "event count mismatch: chain has {count} events, anchor expects {anchored_count}"
                        ));
                    } else if head != last_hash {
                        error = Some("chain head hash does not match anchored head".to_string());
                    }
                }
                None if count == 0 => {}
                None => {
                    error =
                        Some("missing chain head anchor (tail events may be forged)".to_string());
                }
            }
        }

        let head_hash = if count == 0 {
            GENESIS_HASH.to_string()
        } else {
            last_hash
        };
        Ok(ChainStatus {
            session_id: session_id.to_string(),
            valid: error.is_none(),
            events: count,
            head_hash,
            error,
        })
    }

    /// Aggregate stats for a session, including chain verification.
    pub fn session_stats(&self, session_id: &str) -> Result<SessionStats> {
        let (session, events_count, llm_calls, tool_calls, redacted_count) = {
            let conn = self.lock();
            let session = fetch_session(&conn, session_id)?
                .ok_or_else(|| CoreError::NotFound(format!("session {session_id}")))?;
            let (events_count, llm_calls, tool_calls, redacted_count): (i64, i64, i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN kind = 'llm_call' THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN kind = 'tool_call' THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(redacted_count), 0)
                     FROM events WHERE session_id = ?1",
                    params![session_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
            (session, events_count, llm_calls, tool_calls, redacted_count)
        };
        let chain = self.verify_chain(session_id)?;
        Ok(SessionStats {
            session,
            events_count,
            llm_calls,
            tool_calls,
            redacted_count,
            chain,
        })
    }

    // ------------------------------------------------------------------
    // Approvals
    // ------------------------------------------------------------------

    pub fn create_approval(&self, a: &NewApproval) -> Result<Approval> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO approvals (id, session_id, ts_ms, expires_at_ms, tool_name, summary,
                                    risk_reason, payload_json, rule_name, status, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending', ?10)",
            params![
                a.id,
                a.session_id,
                a.ts_ms,
                a.expires_at_ms,
                a.tool_name,
                a.summary,
                a.risk_reason,
                a.payload_json,
                a.rule_name,
                a.kind.as_str()
            ],
        )?;
        fetch_approval(&conn, &a.id)?
            .ok_or_else(|| CoreError::NotFound(format!("approval {}", a.id)))
    }

    pub fn get_approval(&self, id: &str) -> Result<Option<Approval>> {
        let conn = self.lock();
        fetch_approval(&conn, id)
    }

    /// List approvals newest-first, optionally filtered by session and status.
    pub fn list_approvals(
        &self,
        session_id: Option<&str>,
        status: Option<&str>,
    ) -> Result<Vec<Approval>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, session_id, ts_ms, expires_at_ms, tool_name, summary, risk_reason,
                    payload_json, rule_name, status, decision, decided_by, decided_at_ms,
                    kind, response_json
             FROM approvals
             WHERE (?1 IS NULL OR session_id = ?1) AND (?2 IS NULL OR status = ?2)
             ORDER BY ts_ms DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![session_id, status], row_to_approval)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Decide a pending approval without a structured response.
    pub fn decide_approval(
        &self,
        id: &str,
        decision: &str,
        actor: &str,
        halt_session: bool,
    ) -> Result<Approval> {
        self.decide_approval_with_response(id, decision, actor, halt_session, None)
    }

    /// Decide a pending approval and atomically persist an optional structured
    /// human response. The response is informational; it never changes the
    /// normalized allow/deny decision.
    pub fn decide_approval_with_response(
        &self,
        id: &str,
        decision: &str,
        actor: &str,
        halt_session: bool,
        response: Option<&serde_json::Value>,
    ) -> Result<Approval> {
        let decision_norm = match decision
            .trim()
            .to_ascii_lowercase()
            .replace('-', "_")
            .as_str()
        {
            "allow_once" | "approve_once" | "approve" | "allow" => "allow_once",
            "allow_session" | "approve_session" => "allow_session",
            "deny" | "denied" | "block" => "deny",
            other => {
                return Err(CoreError::Invalid(format!(
                    "unknown approval decision `{other}` (expected allow_once, allow_session, or deny)"
                )))
            }
        };
        let new_status = if decision_norm == "deny" {
            "denied"
        } else {
            "approved"
        };
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = fetch_approval(&tx, id)?
            .ok_or_else(|| CoreError::NotFound(format!("approval {id}")))?;
        if existing.status != "pending" {
            return Err(CoreError::Conflict(format!(
                "approval {id} is already {}",
                existing.status
            )));
        }
        // Validate only after the one-time gate check so an unknown/decided
        // approval still returns the correct 404/409 and never changes state.
        let response_json = validate_approval_response(response)?;
        let ts = now_ms();
        tx.execute(
            "UPDATE approvals
             SET status = ?2, decision = ?3, decided_by = ?4, decided_at_ms = ?5,
                 response_json = ?6
             WHERE id = ?1",
            params![id, new_status, decision_norm, actor, ts, response_json],
        )?;
        if halt_session {
            tx.execute(
                "UPDATE sessions SET status = 'halted' WHERE id = ?1",
                params![existing.session_id],
            )?;
        }
        let updated = fetch_approval(&tx, id)?
            .ok_or_else(|| CoreError::NotFound(format!("approval {id}")))?;
        tx.commit()?;
        Ok(updated)
    }

    /// Mark a pending approval as timed out (fail-closed deny).
    pub fn expire_approval(&self, id: &str, now_ms: i64) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE approvals
             SET status = 'timed_out', decision = COALESCE(decision, 'deny'),
                 decided_by = COALESCE(decided_by, 'timeout'), decided_at_ms = ?2
             WHERE id = ?1 AND status = 'pending'",
            params![id, now_ms],
        )?;
        Ok(())
    }

    /// Mark a pending approval as timed out but fail open (`allow_once`).
    /// Only used when a policy explicitly sets `approvals.fail_closed: false`.
    pub fn expire_approval_allow(&self, id: &str, now_ms: i64) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE approvals
             SET status = 'approved', decision = 'allow_once',
                 decided_by = 'timeout-fail-open', decided_at_ms = ?2
             WHERE id = ?1 AND status = 'pending'",
            params![id, now_ms],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // File snapshots / versions (used by bbox-snapshot)
    // ------------------------------------------------------------------

    pub fn upsert_file_snapshot(&self, snap: &FileSnapshot) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO file_snapshots (session_id, path, state_before, sha256_before, mode_before,
                                         state_after, sha256_after, captured_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(session_id, path) DO UPDATE SET
                state_before = excluded.state_before,
                sha256_before = excluded.sha256_before,
                mode_before = excluded.mode_before,
                captured_at = excluded.captured_at",
            params![
                snap.session_id,
                snap.path,
                snap.state_before,
                snap.sha256_before,
                snap.mode_before,
                snap.state_after,
                snap.sha256_after,
                snap.captured_at
            ],
        )?;
        Ok(())
    }

    pub fn update_file_snapshot_after(
        &self,
        session_id: &str,
        path: &str,
        state_after: &str,
        sha256_after: Option<&str>,
    ) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE file_snapshots SET state_after = ?3, sha256_after = ?4
             WHERE session_id = ?1 AND path = ?2",
            params![session_id, path, state_after, sha256_after],
        )?;
        Ok(())
    }

    pub fn get_file_snapshot(&self, session_id: &str, path: &str) -> Result<Option<FileSnapshot>> {
        let conn = self.lock();
        let snap = conn
            .query_row(
                "SELECT session_id, path, state_before, sha256_before, mode_before,
                        state_after, sha256_after, captured_at
                 FROM file_snapshots WHERE session_id = ?1 AND path = ?2",
                params![session_id, path],
                row_to_file_snapshot,
            )
            .optional()?;
        Ok(snap)
    }

    pub fn list_file_snapshots(&self, session_id: &str) -> Result<Vec<FileSnapshot>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT session_id, path, state_before, sha256_before, mode_before,
                    state_after, sha256_after, captured_at
             FROM file_snapshots WHERE session_id = ?1 ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![session_id], row_to_file_snapshot)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn insert_file_version(&self, v: &FileVersion) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO file_versions (session_id, path, ts_ms, state, sha256, mode)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(session_id, path, ts_ms) DO UPDATE SET
                state = excluded.state, sha256 = excluded.sha256, mode = excluded.mode",
            params![v.session_id, v.path, v.ts_ms, v.state, v.sha256, v.mode],
        )?;
        Ok(())
    }

    pub fn list_file_versions(&self, session_id: &str) -> Result<Vec<FileVersion>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT session_id, path, ts_ms, state, sha256, mode
             FROM file_versions WHERE session_id = ?1 ORDER BY path ASC, ts_ms ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |r| {
            Ok(FileVersion {
                session_id: r.get(0)?,
                path: r.get(1)?,
                ts_ms: r.get(2)?,
                state: r.get(3)?,
                sha256: r.get(4)?,
                mode: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Generate a fresh approval id (`apr_<12 hex>`).
    pub fn new_approval_id() -> String {
        gen_id("apr")
    }
}

fn fetch_session(conn: &Connection, id: &str) -> Result<Option<Session>> {
    let s = conn
        .query_row(
            "SELECT id, harness, cwd, started_at, ended_at, status, total_tokens_in,
                    total_tokens_out, total_cost_usd, policy_hash
             FROM sessions WHERE id = ?1",
            params![id],
            row_to_session,
        )
        .optional()?;
    Ok(s)
}

fn fetch_approval(conn: &Connection, id: &str) -> Result<Option<Approval>> {
    let a = conn
        .query_row(
            "SELECT id, session_id, ts_ms, expires_at_ms, tool_name, summary, risk_reason,
                    payload_json, rule_name, status, decision, decided_by, decided_at_ms,
                    kind, response_json
             FROM approvals WHERE id = ?1",
            params![id],
            row_to_approval,
        )
        .optional()?;
    Ok(a)
}

fn row_to_session(r: &Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        id: r.get(0)?,
        harness: r.get(1)?,
        cwd: r.get(2)?,
        started_at: r.get(3)?,
        ended_at: r.get(4)?,
        status: r.get(5)?,
        total_tokens_in: r.get(6)?,
        total_tokens_out: r.get(7)?,
        total_cost_usd: r.get(8)?,
        policy_hash: r.get(9)?,
    })
}

fn row_to_event(r: &Row<'_>) -> rusqlite::Result<EventRecord> {
    Ok(EventRecord {
        seq: r.get(0)?,
        session_id: r.get(1)?,
        ts_ms: r.get(2)?,
        kind: r.get(3)?,
        provider: r.get(4)?,
        model: r.get(5)?,
        tool_name: r.get(6)?,
        payload_json: r.get(7)?,
        redacted_count: r.get(8)?,
        decision: r.get(9)?,
        tokens_in: r.get(10)?,
        tokens_out: r.get(11)?,
        cost_usd: r.get(12)?,
        prev_hash: r.get(13)?,
        event_hash: r.get(14)?,
    })
}

fn row_to_approval(r: &Row<'_>) -> rusqlite::Result<Approval> {
    Ok(Approval {
        id: r.get(0)?,
        session_id: r.get(1)?,
        ts_ms: r.get(2)?,
        expires_at_ms: r.get(3)?,
        tool_name: r.get(4)?,
        summary: r.get(5)?,
        risk_reason: r.get(6)?,
        payload_json: r.get(7)?,
        rule_name: r.get(8)?,
        status: r.get(9)?,
        decision: r.get(10)?,
        decided_by: r.get(11)?,
        decided_at_ms: r.get(12)?,
        kind: r
            .get::<_, Option<String>>(13)?
            .as_deref()
            .and_then(ApprovalKind::from_str_loose)
            .unwrap_or_default(),
        response_json: r.get(14)?,
    })
}

fn validate_approval_response(response: Option<&serde_json::Value>) -> Result<Option<String>> {
    let Some(value) = response else {
        return Ok(None);
    };
    if !value.is_object() {
        return Err(CoreError::Invalid(
            "approval response must be a JSON object".to_string(),
        ));
    }
    let encoded = serde_json::to_string(value)?;
    if encoded.len() > MAX_APPROVAL_RESPONSE_BYTES {
        return Err(CoreError::Invalid(format!(
            "approval response exceeds {MAX_APPROVAL_RESPONSE_BYTES} bytes"
        )));
    }
    Ok(Some(encoded))
}

fn row_to_file_snapshot(r: &Row<'_>) -> rusqlite::Result<FileSnapshot> {
    Ok(FileSnapshot {
        session_id: r.get(0)?,
        path: r.get(1)?,
        state_before: r.get(2)?,
        sha256_before: r.get(3)?,
        mode_before: r.get(4)?,
        state_after: r.get(5)?,
        sha256_after: r.get(6)?,
        captured_at: r.get(7)?,
    })
}

/// Helper used by snapshot and proxy code to derive a stable short digest.
pub fn short_digest(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hex::encode(hasher.finalize());
    digest[..8].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NewEvent;
    use serde_json::json;

    fn temp_ledger() -> (tempfile::TempDir, Ledger) {
        let dir = tempfile::tempdir().expect("tempdir");
        let ledger = Ledger::open(dir.path()).expect("open ledger");
        (dir, ledger)
    }

    #[test]
    fn wal_mode_is_enabled() {
        let (_dir, ledger) = temp_ledger();
        assert_eq!(ledger.journal_mode().unwrap(), "wal");
    }

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let (dir, ledger) = temp_ledger();
        ledger
            .create_session("s_test", "mock", "/tmp", "policyhash", Some(1000))
            .unwrap();
        let e1 = ledger
            .append_event(
                NewEvent::new("s_test", "llm_call")
                    .provider("openai")
                    .model("gpt-4o")
                    .payload(json!({"hello": "world"}))
                    .usage(1000, 500, 0.0075)
                    .ts_ms(1100),
            )
            .unwrap();
        let e2 = ledger
            .append_event(NewEvent::new("s_test", "tool_call").payload(json!({"tool": "x"})))
            .unwrap();
        assert_eq!(e1.prev_hash, GENESIS_HASH);
        assert_eq!(e2.prev_hash, e1.event_hash);
        assert_eq!(e2.seq, e1.seq + 1);

        let status = ledger.verify_chain("s_test").unwrap();
        assert!(status.valid, "{:?}", status.error);
        assert_eq!(status.events, 2);

        let session = ledger.get_session("s_test").unwrap().unwrap();
        assert_eq!(session.total_tokens_in, 1000);
        assert_eq!(session.total_tokens_out, 500);
        assert!((session.total_cost_usd - 0.0075).abs() < 1e-12);

        // Tamper with a payload directly through SQLite.
        {
            let conn = Connection::open(dir.path().join("ledger.db")).unwrap();
            conn.execute(
                "UPDATE events SET payload_json = '{\"tampered\":true}' WHERE seq = ?1",
                params![e1.seq],
            )
            .unwrap();
        }
        let status = ledger.verify_chain("s_test").unwrap();
        assert!(!status.valid);
        assert!(status.error.unwrap().contains("hash mismatch"));
    }

    #[test]
    fn deleting_tail_event_is_detected_by_anchor() {
        let (dir, ledger) = temp_ledger();
        ledger
            .create_session("s_tail", "mock", "/tmp", "h", Some(1))
            .unwrap();
        ledger
            .append_event(NewEvent::new("s_tail", "a").ts_ms(1))
            .unwrap();
        ledger
            .append_event(NewEvent::new("s_tail", "b").ts_ms(2))
            .unwrap();
        {
            let conn = Connection::open(dir.path().join("ledger.db")).unwrap();
            conn.execute("DELETE FROM events WHERE kind = 'b'", [])
                .unwrap();
        }
        let status = ledger.verify_chain("s_tail").unwrap();
        assert!(!status.valid);
        assert!(status.error.unwrap().contains("event count mismatch"));
    }

    #[test]
    fn approval_response_and_kind_are_atomic_and_durable() {
        let (_dir, ledger) = temp_ledger();
        ledger
            .create_session("s_resp", "mock", "/tmp", "h", Some(1))
            .unwrap();
        let approval = NewApproval {
            id: "apr_resp".into(),
            session_id: "s_resp".into(),
            ts_ms: 10,
            expires_at_ms: 10_000,
            tool_name: "ask_user".into(),
            summary: "Need two answers".into(),
            risk_reason: "Human input".into(),
            payload_json: json!({"questions": [{"id": "a", "question": "A?"}]}).to_string(),
            rule_name: Some("question_gate".into()),
            kind: ApprovalKind::Question,
        };
        let created = ledger.create_approval(&approval).unwrap();
        assert_eq!(created.kind, ApprovalKind::Question);
        assert!(created.response_json.is_none());

        let response = json!({
            "version": 1,
            "kind": "question",
            "answers": {"a": "yes", "b": "line 1\nline 2"},
            "feedback": {"sentiment": "accepted", "note": "ship after tests"}
        });
        let updated = ledger
            .decide_approval_with_response(
                "apr_resp",
                "allow_once",
                "tester",
                false,
                Some(&response),
            )
            .unwrap();
        assert_eq!(updated.kind, ApprovalKind::Question);
        let stored = updated.response_json.as_deref().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stored).unwrap();
        assert_eq!(parsed["answers"]["b"], "line 1\nline 2");
        assert_eq!(parsed["feedback"]["note"], "ship after tests");

        let reread = ledger.get_approval("apr_resp").unwrap().unwrap();
        assert_eq!(reread.response_json.as_deref(), Some(stored));
        assert!(matches!(
            ledger.decide_approval_with_response(
                "apr_resp",
                "deny",
                "tester",
                false,
                Some(&json!({"answers": {"a": "overwrite"}})),
            ),
            Err(CoreError::Conflict(_))
        ));
        let after = ledger.get_approval("apr_resp").unwrap().unwrap();
        assert_eq!(after.response_json.as_deref(), Some(stored));
    }

    #[test]
    fn approval_response_rejects_non_objects_and_oversized_payloads() {
        let (_dir, ledger) = temp_ledger();
        ledger
            .create_session("s_bad_resp", "mock", "/tmp", "h", Some(1))
            .unwrap();
        for (id, kind) in [("apr_arr", ApprovalKind::Tool), ("apr_big", ApprovalKind::Plan)] {
            ledger
                .create_approval(&NewApproval {
                    id: id.into(),
                    session_id: "s_bad_resp".into(),
                    ts_ms: 1,
                    expires_at_ms: 10_000,
                    tool_name: "x".into(),
                    summary: "x".into(),
                    risk_reason: "x".into(),
                    payload_json: "{}".into(),
                    rule_name: None,
                    kind,
                })
                .unwrap();
        }
        assert!(matches!(
            ledger.decide_approval_with_response(
                "apr_arr",
                "allow_once",
                "tester",
                false,
                Some(&json!(["not", "an", "object"])),
            ),
            Err(CoreError::Invalid(_))
        ));
        let oversized = json!({"text": "x".repeat(MAX_APPROVAL_RESPONSE_BYTES)});
        assert!(matches!(
            ledger.decide_approval_with_response(
                "apr_big",
                "allow_once",
                "tester",
                false,
                Some(&oversized),
            ),
            Err(CoreError::Invalid(_))
        ));
        // Invalid submissions must leave the one-time gate pending.
        assert_eq!(
            ledger
                .list_approvals(Some("s_bad_resp"), Some("pending"))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn old_approval_rows_migrate_additively_as_tool_gates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE approvals (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    ts_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    tool_name TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    risk_reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    rule_name TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    decision TEXT,
                    decided_by TEXT,
                    decided_at_ms INTEGER
                );
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO approvals (
                    id, session_id, ts_ms, expires_at_ms, tool_name, summary,
                    risk_reason, payload_json, status
                ) VALUES ('old', 's', 1, 2, 'shell.exec', 'legacy', 'risk', '{}', 'pending');",
            )
            .unwrap();
        }
        let ledger = Ledger::open(dir.path()).unwrap();
        let old = ledger.get_approval("old").unwrap().unwrap();
        assert_eq!(old.kind, ApprovalKind::Tool);
        assert!(old.response_json.is_none());
        let columns = {
            let conn = Connection::open(&path).unwrap();
            let mut stmt = conn.prepare("PRAGMA table_info(approvals)").unwrap();
            let names = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            names
        };
        assert!(columns.iter().any(|name| name == "kind"));
        assert!(columns.iter().any(|name| name == "response_json"));
    }

    #[test]
    fn approvals_flow_and_conflict() {
        let (_dir, ledger) = temp_ledger();
        ledger
            .create_session("s_appr", "mock", "/tmp", "h", Some(1))
            .unwrap();
        let a = NewApproval {
            id: "apr_1".into(),
            session_id: "s_appr".into(),
            ts_ms: 10,
            expires_at_ms: 1000,
            tool_name: "shell.exec".into(),
            summary: "rm -rf ./x".into(),
            risk_reason: "destructive".into(),
            payload_json: "{}".into(),
            rule_name: Some("destructive_shell_gate".into()),
            kind: crate::ApprovalKind::Tool,
        };
        ledger.create_approval(&a).unwrap();
        assert_eq!(
            ledger
                .list_approvals(Some("s_appr"), Some("pending"))
                .unwrap()
                .len(),
            1
        );
        let decided = ledger
            .decide_approval("apr_1", "allow_session", "tester", false)
            .unwrap();
        assert_eq!(decided.status, "approved");
        assert_eq!(decided.decision.as_deref(), Some("allow_session"));
        let err = ledger
            .decide_approval("apr_1", "deny", "tester", false)
            .unwrap_err();
        assert!(matches!(err, CoreError::Conflict(_)));

        let a2 = NewApproval {
            id: "apr_2".into(),
            ..a.clone()
        };
        let a2 = NewApproval {
            id: "apr_2".into(),
            ..a2
        };
        ledger.create_approval(&a2).unwrap();
        let denied = ledger
            .decide_approval("apr_2", "deny", "tester", true)
            .unwrap();
        assert_eq!(denied.status, "denied");
        assert!(ledger.session_halted("s_appr").unwrap());
        assert!(matches!(
            ledger.decide_approval("nope", "deny", "tester", false),
            Err(CoreError::NotFound(_))
        ));
    }
}
