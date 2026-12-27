// SPDX-License-Identifier: Apache-2.0
// Contract tests for top-level export structure and chain metadata validation.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const script = process.env.BBOX_TEST_SCRIPT
  ? resolve(process.env.BBOX_TEST_SCRIPT)
  : fileURLToPath(new URL('./post-comment.mjs', import.meta.url));

function fixture() {
  const prev_hash = '0'.repeat(64);
  const seq = 1;
  const ts_ms = 1700000000000;
  const kind = 'test';
  const payload_json = '{}';
  const event_hash = sha(`${prev_hash}${seq}${ts_ms}${kind}${payload_json}`);
  const event = { seq, ts_ms, kind, prev_hash, event_hash, payload_json };
  const chain = { valid: true, events: 1, head_hash: event_hash };
  const body = { schema: 'blackbox.session.v1', session: { id: 'contract-test' }, chain, events_count: 1 };
  const digest_basis = JSON.stringify(body);
  return {
    ...body,
    digest_basis,
    digest: sha(digest_basis),
    events: [event],
    events_digest: sha(`${seq}|${ts_ms}|${kind}|${prev_hash}|${event_hash}|${payload_json}\n`),
  };
}

// Recompute `digest_basis`/`digest` after mutating the export body so that
// only the targeted chain check fails.
function reseal(exportObj) {
  const copy = { ...exportObj };
  delete copy.digest;
  delete copy.digest_basis;
  delete copy.events;
  delete copy.events_digest;
  exportObj.digest_basis = JSON.stringify(copy);
  exportObj.digest = sha(exportObj.digest_basis);
  return exportObj;
}

function run(data, extra = []) {
  const dir = mkdtempSync(join(tmpdir(), 'bbox-contract-'));
  try {
    const input = join(dir, 'export.json');
    const output = join(dir, 'attest.json');
    writeFileSync(input, JSON.stringify(data));
    const p = spawnSync(
      process.execPath,
      [script, '--export', input, '--attestation-out', output, '--no-comment', ...extra],
      { cwd: dir, env: {}, encoding: 'utf8', timeout: 5000 },
    );
    return { status: p.status, stdout: p.stdout, stderr: p.stderr, attest: JSON.parse(readFileSync(output, 'utf8')) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function assertInvalid(data, chainError, expectedStatus = 1, extra = []) {
  const r = run(data, extra);
  assert.equal(r.status, expectedStatus);
  assert.equal(r.attest.chain_valid, false);
  assert.equal(r.attest.chain_verified, false);
  assert.equal(r.attest.chain_error, chainError);
  assert.equal(r.attest.events_digest, null);
  assert.match(r.stdout, /INVALID/);
  assert.doesNotMatch(r.stderr, /TypeError|Cannot read properties|Cannot convert object/);
  return r;
}

test('export without events is rejected even when the digest still verifies', () => {
  const d = fixture();
  delete d.events;
  delete d.events_digest;
  const r = assertInvalid(d, 'export has no events; re-export with --include-events');
  assert.equal(r.attest.digest_verified, true);
});

test('no-fail override cannot turn a missing event list into a valid attestation', () => {
  const d = fixture();
  delete d.events;
  delete d.events_digest;
  assertInvalid(d, 'export has no events; re-export with --include-events', 0, ['--no-fail-on-invalid-chain']);
});

test('non-array events are rejected', () => {
  for (const events of [null, {}, 'events', 42]) {
    const d = fixture();
    d.events = events;
    assertInvalid(d, 'events is not an array');
  }
});

test('events_digest without events is rejected', () => {
  const d = fixture();
  delete d.events;
  assertInvalid(d, 'events_digest present without events');
});

test('events_digest must be a lowercase 64-hex string when events are present', () => {
  for (const mutate of [
    (d) => delete d.events_digest,
    (d) => { d.events_digest = null; },
    (d) => { d.events_digest = 123; },
    (d) => { d.events_digest = {}; },
    (d) => { d.events_digest = 'abc'; },
    (d) => { d.events_digest = d.events_digest.toUpperCase(); },
  ]) {
    const d = fixture();
    mutate(d);
    assertInvalid(d, 'events_digest is missing or invalid');
  }
});

test('chain.events must be a non-negative safe integer', () => {
  for (const value of ['1', 1.5, -1, Number.MAX_SAFE_INTEGER + 1, null, undefined]) {
    const d = fixture();
    if (value === undefined) delete d.chain.events;
    else d.chain.events = value;
    assertInvalid(reseal(d), 'chain.events is not a non-negative safe integer');
  }
});

test('chain.head_hash must be a lowercase 64-hex string', () => {
  for (const value of [null, 123, 'a'.repeat(63), 'A'.repeat(64), 'g'.repeat(64), undefined]) {
    const d = fixture();
    if (value === undefined) delete d.chain.head_hash;
    else d.chain.head_hash = value;
    assertInvalid(reseal(d), 'chain.head_hash is not a 64-character lowercase hex digest');
  }
});

test('chain event count and head must match the exported events', () => {
  const d1 = fixture();
  d1.chain.events = 2;
  assertInvalid(reseal(d1), 'chain event count 2 != exported events 1');
  const d2 = fixture();
  d2.chain.head_hash = 'a'.repeat(64);
  assertInvalid(reseal(d2), 'exported events do not reach the reported chain head');
});

test('inconsistent or non-string chain.error is rejected', () => {
  const d1 = fixture();
  d1.chain.error = 'boom';
  assertInvalid(reseal(d1), 'chain metadata is inconsistent (valid with an error)');
  const d2 = fixture();
  d2.chain.error = 42;
  assertInvalid(reseal(d2), 'chain.error is not a string');
});

test('digest mismatch invalidates the attestation without hiding a chain error', () => {
  const d1 = fixture();
  d1.session.id = 'tampered-after-digest';
  const r1 = run(d1);
  assert.equal(r1.status, 1);
  assert.equal(r1.attest.digest_verified, false);
  assert.equal(r1.attest.chain_valid, false);
  assert.equal(r1.attest.chain_verified, true);
  assert.equal(r1.attest.chain_error, 'export digest mismatch');
  assert.match(r1.stdout, /INVALID/);

  const d2 = fixture();
  d2.events_digest = 'f'.repeat(64);
  d2.session.id = 'tampered-after-digest';
  const r2 = run(d2);
  assert.equal(r2.status, 1);
  assert.equal(r2.attest.digest_verified, false);
  assert.equal(r2.attest.chain_verified, false);
  assert.equal(r2.attest.chain_error, 'events_digest mismatch');
});

test('export claiming an invalid chain fails even when events are self-consistent', () => {
  const d = fixture();
  d.chain.valid = false;
  d.chain.error = 'anchor mismatch';
  const r = run(reseal(d));
  assert.equal(r.status, 1);
  assert.equal(r.attest.chain_valid, false);
  assert.equal(r.attest.chain_verified, true);
  assert.equal(r.attest.chain_error, 'anchor mismatch');
});

test('empty event list with genesis head verifies', () => {
  const d = fixture();
  d.events = [];
  d.events_count = 0;
  d.chain.events = 0;
  d.chain.head_hash = '0'.repeat(64);
  d.events_digest = sha('');
  const r = run(reseal(d));
  assert.equal(r.status, 0);
  assert.equal(r.attest.chain_valid, true);
  assert.equal(r.attest.chain_verified, true);
  assert.equal(r.attest.digest_verified, true);
  assert.equal(r.attest.events_digest, sha(''));
});
