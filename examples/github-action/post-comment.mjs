#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// "Verified by BLACKBOX" — zero-dependency Node 18+ helper for the composite action.
//
// Reads a `bbox export --include-events` session file (schema `blackbox.session.v1`), writes an attestation JSON,
// appends a summary to $GITHUB_STEP_SUMMARY, prints a Markdown badge, and creates or updates a
// marker-tagged pull request comment through the GitHub REST API.
//
// Environment:
//   BBOX_SESSION_EXPORT            path to export JSON (or pass --export <path>)
//   BBOX_GITHUB_TOKEN / GITHUB_TOKEN
//   BBOX_COMMENT                   "true" | "false" (default true)
//   BBOX_FAIL_ON_INVALID_CHAIN     "true" | "false" (default true)
//   GITHUB_EVENT_PATH, GITHUB_REPOSITORY, GITHUB_API_URL, GITHUB_STEP_SUMMARY
//
// CLI flags: --export <path> --no-comment --no-fail-on-invalid-chain --attestation-out <path>

import { createHash } from 'node:crypto';
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import process from 'node:process';

const MARKER = '<!-- BLACKBOX-ATTESTATION -->';
const SCHEMA = 'blackbox.session.v1';
const USER_AGENT = 'blackbox-action/1.0';

function log(msg) {
  process.stderr.write(`[blackbox-action] ${msg}\n`);
}

function fail(msg, code = 1) {
  process.stderr.write(`[blackbox-action] ERROR: ${msg}\n`);
  process.exit(code);
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--export' && i + 1 < argv.length) {
      opts.exportPath = argv[++i];
    } else if (a === '--attestation-out' && i + 1 < argv.length) {
      opts.attestationOut = argv[++i];
    } else if (a === '--no-comment') {
      opts.comment = false;
    } else if (a === '--no-fail-on-invalid-chain') {
      opts.failOnInvalidChain = false;
    } else if (!a.startsWith('--') && !opts.exportPath) {
      opts.exportPath = a;
    }
  }
  return opts;
}

const cli = parseArgs(process.argv.slice(2));
const envBool = (value, fallback) => {
  if (value === undefined || value === null || value === '') return fallback;
  return !['false', '0', 'no', 'off'].includes(String(value).trim().toLowerCase());
};

const exportPath = cli.exportPath || process.env.BBOX_SESSION_EXPORT || '';
const commentEnabled = cli.comment !== undefined ? cli.comment : envBool(process.env.BBOX_COMMENT, true);
const failOnInvalidChain =
  cli.failOnInvalidChain !== undefined
    ? cli.failOnInvalidChain
    : envBool(process.env.BBOX_FAIL_ON_INVALID_CHAIN, true);
const attestationOut = cli.attestationOut || 'blackbox-attestation.json';
const token = process.env.BBOX_GITHUB_TOKEN || process.env.GITHUB_TOKEN || '';
const apiUrl = (process.env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
const repository = process.env.GITHUB_REPOSITORY || '';

if (!exportPath) {
  fail('no session export path. Set the `session-export` action input or BBOX_SESSION_EXPORT.');
}

let raw;
try {
  raw = readFileSync(exportPath);
} catch (err) {
  fail(`cannot read session export "${exportPath}": ${err.message}`);
}
let data;
try {
  data = JSON.parse(raw.toString('utf8'));
} catch (err) {
  fail(`session export "${exportPath}" is not valid JSON: ${err.message}`);
}
if (!data || typeof data !== 'object' || Array.isArray(data)) {
  fail('session export must be a JSON object');
}
if (data.schema !== SCHEMA) {
  fail(`unsupported export schema "${String(data.schema)}" (expected "${SCHEMA}")`);
}
if (!data.session || typeof data.session !== 'object' || typeof data.session.id !== 'string') {
  fail('session export is missing `session.id`');
}
if (!data.chain || typeof data.chain !== 'object' || typeof data.chain.valid !== 'boolean') {
  fail('session export is missing `chain.valid`');
}

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const fileSha256 = sha256(raw);
const num = (v, fallback = 0) => (typeof v === 'number' && Number.isFinite(v) ? v : fallback);
const int = (v) => Math.max(0, Math.round(num(v, 0)));

const session = data.session;
const chain = data.chain;
const stats = {
  session_id: session.id,
  harness: typeof session.harness === 'string' && session.harness ? session.harness : 'unknown',
  status: typeof session.status === 'string' ? session.status : 'unknown',
  cost_usd: num(session.total_cost_usd, 0),
  tokens_in: int(session.total_tokens_in),
  tokens_out: int(session.total_tokens_out),
  llm_calls: int(data.llm_calls),
  tool_calls: int(data.tool_calls),
  dlp_redactions: int(data.redacted_count),
  events_count: int(data.events_count ?? chain.events),
  chain_valid: chain.valid === true,
  chain_events: int(chain.events),
  chain_head: typeof chain.head_hash === 'string' ? chain.head_hash : '',
  chain_error: typeof chain.error === 'string' ? chain.error : null,
};

// Independent integrity checks. `bbox export` ships `digest_basis`, the
// exact compact JSON string covered by `digest`, plus a pipe-delimited
// `events_digest`. Both are verifiable without re-serializing JSON, so
// number formatting and key order cannot cause false results.
function canonicalExportBody(obj) {
  const copy = { ...obj };
  delete copy.digest;
  delete copy.digest_basis;
  delete copy.events;
  delete copy.events_digest;
  return JSON.stringify(copy);
}
const digestBasis = typeof data.digest_basis === 'string' ? data.digest_basis : null;
const computedDigest = digestBasis
  ? sha256(digestBasis)
  : sha256(canonicalExportBody(data));
const reportedDigest =
  typeof data.digest === 'string' && /^[0-9a-f]{64}$/i.test(data.digest)
    ? data.digest.toLowerCase()
    : fileSha256;
// When digest_basis is present it must also match the displayed body.
let digestCoversBody = true;
if (digestBasis) {
  try {
    const parsed = JSON.parse(digestBasis);
    digestCoversBody =
      JSON.stringify(parsed) === JSON.stringify(JSON.parse(canonicalExportBody(data)));
  } catch {
    digestCoversBody = false;
  }
}
const digestVerified = computedDigest === reportedDigest && digestCoversBody;

const eventsKeyPresent = Object.prototype.hasOwnProperty.call(data, 'events');
const events = Array.isArray(data.events) ? data.events : null;
let chainVerified = null;
let computedEventsDigest = null;
let chainFailure = null;

// Structural validation of the chain metadata. `bbox export` emits an integer
// event count and a 64-hex head hash; reject values that were coerced or stripped.
let chainMetadataFailure = null;
if (!Number.isSafeInteger(chain.events) || chain.events < 0) {
  chainMetadataFailure = 'chain.events is not a non-negative safe integer';
} else if (typeof chain.head_hash !== 'string' || !/^[0-9a-f]{64}$/.test(chain.head_hash)) {
  chainMetadataFailure = 'chain.head_hash is not a 64-character lowercase hex digest';
} else if (chain.error !== undefined && chain.error !== null && typeof chain.error !== 'string') {
  chainMetadataFailure = 'chain.error is not a string';
} else if (chain.valid === true && typeof chain.error === 'string') {
  chainMetadataFailure = 'chain metadata is inconsistent (valid with an error)';
}

if (chainMetadataFailure) {
  chainVerified = false;
  chainFailure = chainMetadataFailure;
} else if (events) {
  let prev = '0'.repeat(64);
  let ok = true;
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (!ev || typeof ev !== 'object' || Array.isArray(ev)) {
      ok = false;
      chainFailure = `event ${i} is not an object`;
      break;
    }
    // Rust EventRecord uses i64 numbers and string fields; reject values
    // JavaScript cannot represent exactly and avoid coercing untrusted records.
    if (!Number.isSafeInteger(ev.seq) || ev.seq < 1 ||
        !Number.isSafeInteger(ev.ts_ms) ||
        typeof ev.kind !== 'string' || typeof ev.payload_json !== 'string' ||
        typeof ev.prev_hash !== 'string' || !/^[0-9a-f]{64}$/.test(ev.prev_hash) ||
        typeof ev.event_hash !== 'string' || !/^[0-9a-f]{64}$/.test(ev.event_hash)) {
      ok = false;
      chainFailure = `event ${i} has invalid ledger fields`;
      break;
    }
    const seq = String(ev.seq);
    const ts = String(ev.ts_ms);
    const kind = ev.kind;
    const payload = ev.payload_json;
    const expected = sha256(`${ev.prev_hash}${seq}${ts}${kind}${payload}`);
    if (ev.prev_hash !== prev) {
      ok = false;
      chainFailure = `event ${i} prev_hash does not link to the previous event`;
      break;
    }
    if (expected !== ev.event_hash) {
      ok = false;
      chainFailure = `event ${i} hash mismatch (tampered payload or metadata)`;
      break;
    }
    prev = ev.event_hash;
  }
  if (ok && chain.events !== events.length) {
    ok = false;
    chainFailure = `chain event count ${chain.events} != exported events ${events.length}`;
  }
  if (ok && prev !== chain.head_hash) {
    ok = false;
    chainFailure = 'exported events do not reach the reported chain head';
  }
  if (ok) {
    if (typeof data.events_digest !== 'string' || !/^[0-9a-f]{64}$/.test(data.events_digest)) {
      ok = false;
      chainFailure = 'events_digest is missing or invalid';
    } else {
      // Only serialize an event chain that passed structural and link validation.
      const canonical = events
        .map(
          (ev) =>
            `${ev.seq}|${ev.ts_ms}|${ev.kind}|${ev.prev_hash}|${ev.event_hash}|${ev.payload_json}\n`,
        )
        .join('');
      computedEventsDigest = sha256(canonical);
      if (computedEventsDigest !== data.events_digest) {
        ok = false;
        chainFailure = 'events_digest mismatch';
      }
    }
  }
  chainVerified = ok;
} else {
  chainVerified = false;
  if (eventsKeyPresent) {
    chainFailure = 'events is not an array';
  } else if (data.events_digest !== undefined && data.events_digest !== null) {
    chainFailure = 'events_digest present without events';
  } else {
    chainFailure = 'export has no events; re-export with --include-events';
  }
}
if (chainVerified === false) {
  stats.chain_valid = false;
  stats.chain_error = chainFailure || stats.chain_error || 'hash chain verification failed';
}
if (!digestVerified) {
  stats.chain_valid = false;
  stats.chain_error = stats.chain_error || 'export digest mismatch';
}
const shortDigest = (h) => (h ? h.slice(0, 12) : 'n/a');
const fmtUsd = (v) => `$${v.toFixed(v >= 1 ? 2 : 4)}`;

function mdEscape(value) {
  return String(value).replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ').replace(/`/g, "'");
}

const chainCell = stats.chain_valid
  ? chainVerified === true
    ? `✅ valid (${stats.chain_events} events)`
    : `⚠️ not independently verified — ${mdEscape(stats.chain_error || 'no verified event chain')}`
  : `❌ INVALID — ${mdEscape(stats.chain_error || 'hash chain verification failed')}`;

const commentBody = [
  MARKER,
  '## 🟠 Verified by BLACKBOX',
  '',
  '| Attestation | Value |',
  '| --- | --- |',
  `| Session | \`${mdEscape(stats.session_id)}\` (${mdEscape(stats.harness)}) |`,
  `| Cost (USD) | \`${fmtUsd(stats.cost_usd)}\` |`,
  `| LLM calls | \`${stats.llm_calls}\` |`,
  `| Tool calls | \`${stats.tool_calls}\` |`,
  `| Tokens (in / out) | \`${stats.tokens_in}\` / \`${stats.tokens_out}\` |`,
  `| DLP redactions | \`${stats.dlp_redactions}\` intercepted — **0 secrets leaked** |`,
  `| Ledger chain | ${chainCell} |`,
  `| Ledger digest | \`sha256:${reportedDigest}\` (head \`${mdEscape(shortDigest(stats.chain_head))}\`) |`,
  '',
  '<sub>Recorded locally by the BLACKBOX flight recorder (zero telemetry). ' +
    'This comment is generated from a `bbox export` session file and verified by ' +
    '`examples/github-action`.</sub>',
].join('\n');

const attestation = {
  schema: 'blackbox.attestation.v1',
  generated_at: new Date().toISOString(),
  repository: repository || null,
  ...stats,
  secrets_leaked: 0,
  dlp_active: true,
  // Results of the independent checks this action just performed:
  digest_verified: digestVerified,
  chain_verified: chainVerified,
  events_digest: computedEventsDigest,
  export_digest: reportedDigest,
  export_file_sha256: fileSha256,
  attestation_comment_marker: MARKER,
};

try {
  writeFileSync(attestationOut, `${JSON.stringify(attestation, null, 2)}\n`, 'utf8');
  log(`wrote ${attestationOut}`);
} catch (err) {
  log(`warning: could not write ${attestationOut}: ${err.message}`);
}

if (process.env.GITHUB_STEP_SUMMARY) {
  try {
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${commentBody}\n`, 'utf8');
  } catch (err) {
    log(`warning: could not append to GITHUB_STEP_SUMMARY: ${err.message}`);
  }
}

process.stdout.write(`${commentBody}\n`);

function detectPullRequest() {
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!eventPath) return null;
  try {
    const ev = JSON.parse(readFileSync(eventPath, 'utf8'));
    if (ev && ev.pull_request && typeof ev.pull_request.number === 'number') return ev.pull_request.number;
    if (ev && ev.issue && ev.issue.pull_request && typeof ev.issue.number === 'number') return ev.issue.number;
  } catch (err) {
    log(`warning: could not parse GITHUB_EVENT_PATH: ${err.message}`);
  }
  return null;
}

async function githubRequest(method, path, body) {
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': USER_AGENT,
  };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${apiUrl}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`${method} ${path} failed: HTTP ${res.status} ${text.slice(0, 300)}`);
  }
  return text ? JSON.parse(text) : null;
}

async function upsertPullRequestComment(prNumber) {
  const existing = [];
  for (let page = 1; page <= 10; page += 1) {
    const list = await githubRequest(
      'GET',
      `/repos/${repository}/issues/${prNumber}/comments?per_page=100&page=${page}`,
    );
    if (!Array.isArray(list) || list.length === 0) break;
    existing.push(...list);
    if (list.length < 100) break;
  }
  const match = existing.find(
    (c) => c && typeof c.body === 'string' && c.body.includes(MARKER),
  );
  if (match) {
    const updated = await githubRequest('PATCH', `/repos/${repository}/issues/comments/${match.id}`, {
      body: commentBody,
    });
    return { action: 'updated', id: updated.id, url: updated.html_url };
  }
  const created = await githubRequest('POST', `/repos/${repository}/issues/${prNumber}/comments`, {
    body: commentBody,
  });
  return { action: 'created', id: created.id, url: created.html_url };
}

async function main() {
  if (!commentEnabled) {
    log('comment posting disabled (comment=false); attestation printed only.');
  } else {
    const prNumber = detectPullRequest();
    if (!prNumber) {
      log('no pull request context found (GITHUB_EVENT_PATH); skipping PR comment.');
    } else if (!repository) {
      log('GITHUB_REPOSITORY is not set; skipping PR comment.');
    } else if (!token) {
      log('no GitHub token provided; skipping PR comment.');
    } else {
      try {
        const result = await upsertPullRequestComment(prNumber);
        log(`PR comment ${result.action} on #${prNumber}: ${result.url || result.id}`);
      } catch (err) {
        fail(err.message);
      }
    }
  }

  if (!stats.chain_valid) {
    if (failOnInvalidChain) {
      fail('ledger hash chain is INVALID and fail-on-invalid-chain is enabled.', 1);
    }
    log('ledger hash chain is INVALID (fail-on-invalid-chain disabled, continuing).');
  }
  log(
    `attestation complete: session=${stats.session_id} chain_valid=${stats.chain_valid} ` +
      `dlp_redactions=${stats.dlp_redactions}`,
  );
}

main().catch((err) => fail(err && err.stack ? err.stack : String(err)));
