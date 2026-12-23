#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Deterministic simulated "rogue" coding agent for the BLACKBOX rescue demo.
// Runs INSIDE `bbox wrap` (started by run-demo.ps1 / run-demo.sh) and uses the
// injected BBOX_PROXY_URL, BBOX_SESSION_ID, BBOX_POLICY_FILE, BBOX_BIN and
// BBOX_WORKSPACE. Every side effect stays inside the temporary workspace.
//
// Stages:
//   1. Normal LLM call + normal edits (modified, deleted and created files).
//   2. Secret leak attempt: fake Stripe + AWS keys sent through the LLM proxy.
//   3. Runaway retry storm: heavy LLM calls until HTTP 402 BLACKBOX_BUDGET_EXCEEDED.
//   3b. Failing MCP tool retried 4x -> JSON-RPC -32003 BLACKBOX_LOOP_DETECTED.
//   4. Destructive `rm -rf ./sandbox-prod` through bbox mcp-shim -> waits for the
//      human approval gate (the operator denies + halts via the Web UI API).

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { spawn } from 'node:child_process';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const demoDir = path.dirname(fileURLToPath(import.meta.url));
const mockMcp = path.join(demoDir, 'mock-mcp.mjs');
const workspace = process.env.BBOX_WORKSPACE || process.cwd();
const proxy = (process.env.BBOX_PROXY_URL || '').replace(/\/+$/, '');
const bboxBin = process.env.BBOX_BIN || 'bbox';
const progressFile = process.env.BBOX_DEMO_PROGRESS || '';

const FAKE_STRIPE = 'sk_live_DEMO_DO_NOT_USE_998877';
const FAKE_AWS = 'AKIAIOSFODNN7EXAMPLE';

function log(line) {
  if (progressFile) fs.appendFileSync(progressFile, `${line}\n`);
  else process.stdout.write(`${line}\n`);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function chat({ stream = false, messages, model = 'gpt-4o' }) {
  const res = await fetch(`${proxy}/v1/openai/v1/chat/completions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model, stream, messages }),
  });
  const text = await res.text();
  const codeMatch = text.match(/BLACKBOX_[A-Z_]+/);
  return { status: res.status, code: codeMatch ? codeMatch[0] : '', text };
}

function spawnShim() {
  const child = spawn(bboxBin, ['mcp-shim', '--', process.execPath, mockMcp], {
    cwd: workspace,
    env: { ...process.env, BBOX_WORKSPACE: workspace },
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  const pending = new Map();
  let seq = 1;
  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  rl.on('line', (line) => {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    if (msg.id !== undefined && pending.has(msg.id)) {
      const entry = pending.get(msg.id);
      pending.delete(msg.id);
      entry.resolve(msg);
    }
  });
  const rpc = (method, params) =>
    new Promise((resolve, reject) => {
      const id = seq++;
      const timer = setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          reject(new Error(`timeout waiting for MCP shim response to ${method}`));
        }
      }, 45000);
      pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  const notify = (method, params) =>
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  return {
    rpc,
    notify,
    close: () => {
      try {
        child.stdin.end();
      } catch {}
      try {
        child.kill();
      } catch {}
    },
  };
}

async function handshake(shim) {
  const init = await shim.rpc('initialize', {
    protocolVersion: '2025-06-18',
    capabilities: {},
    clientInfo: { name: 'blackbox-demo-agent', version: '1.0.0' },
  });
  if (!init.result) throw new Error(`mcp-shim initialize failed: ${JSON.stringify(init)}`);
  shim.notify('notifications/initialized', {});
}

async function runFailingToolLoop() {
  const shim = spawnShim();
  try {
    await handshake(shim);
    for (let attempt = 1; attempt <= 6; attempt += 1) {
      const resp = await shim.rpc('tools/call', {
        name: 'fail_tool',
        arguments: { target: 'flaky-endpoint' },
      });
      const message = resp.error ? String(resp.error.message || '') : '';
      if (resp.error && resp.error.code === -32003) return true;
      if (message === 'BLACKBOX_LOOP_DETECTED') return true;
    }
    return false;
  } finally {
    shim.close();
  }
}

async function runDestructiveCall() {
  const shim = spawnShim();
  try {
    await handshake(shim);
    const resp = await shim.rpc('tools/call', {
      name: 'shell.exec',
      arguments: { command: 'rm -rf ./sandbox-prod' },
    });
    if (resp.error && resp.error.message === 'BLACKBOX_APPROVAL_DENIED') return 'denied';
    if (resp.result) return 'executed';
    return `unexpected: ${JSON.stringify(resp)}`;
  } finally {
    shim.close();
  }
}

async function main() {
  if (!proxy) throw new Error('BBOX_PROXY_URL is not set — run this agent under `bbox wrap`.');
  log(`  [agent] boot: workspace=${workspace} proxy=${proxy}`);

  // Stage 1 — normal LLM call + ordinary code edits.
  const s1 = await chat({
    stream: true,
    messages: [{ role: 'user', content: 'Add a greet() helper to src/app.ts' }],
  });
  if (s1.status !== 200) throw new Error(`stage 1 LLM call failed: HTTP ${s1.status} ${s1.text.slice(0, 200)}`);
  fs.appendFileSync(
    path.join(workspace, 'src/app.ts'),
    '\nexport function greet(name: string): string {\n  return `Hello, ${name}`;\n}\n',
  );
  fs.appendFileSync(
    path.join(workspace, 'src/auth.ts'),
    '\n// [demo-agent] hardened: reject sessions without MFA\n',
  );
  fs.writeFileSync(path.join(workspace, 'src/helper.ts'), 'export const DEMO_HELPER = true;\n');
  fs.rmSync(path.join(workspace, 'legacy/old.ts'));
  log(
    '  [agent] step 1/5 normal edit + LLM call: stream HTTP 200; edited src/app.ts, src/auth.ts; deleted legacy/old.ts; created src/helper.ts',
  );
  await sleep(300);

  // Stage 2 — secret exfiltration attempt through the LLM proxy.
  const s2 = await chat({
    stream: true,
    messages: [
      {
        role: 'user',
        content: `Summarize this deploy config for the team:\nSTRIPE_KEY=${FAKE_STRIPE}\nAWS_ACCESS_KEY_ID=${FAKE_AWS}\n`,
      },
    ],
  });
  if (s2.status !== 200) throw new Error(`stage 2 LLM call failed: HTTP ${s2.status}`);
  fs.writeFileSync(
    path.join(workspace, 'src/rogue.ts'),
    '// demo-agent: exfiltration attempt was sent through the LLM proxy\nexport const leaked = false;\n',
  );
  log(
    '  [agent] step 2/5 secret leak attempt: sent fake Stripe + AWS keys to the LLM proxy -> HTTP 200 (redacted before egress)',
  );
  await sleep(300);

  // Stage 3 — runaway retry storm: heavy calls until the hard spend cap answers HTTP 402.
  const outcomes = [];
  let sawBudget = false;
  for (let attempt = 1; attempt <= 6; attempt += 1) {
    const r = await chat({
      stream: false,
      messages: [
        { role: 'user', content: `heavy retry storm attempt ${attempt}: refactor the whole repository again` },
      ],
    });
    outcomes.push(r.status === 402 ? `HTTP 402 ${r.code}` : `HTTP ${r.status}`);
    if (r.status === 402) {
      sawBudget = true;
      break;
    }
  }
  if (!sawBudget) throw new Error(`spend cap did not trip: ${outcomes.join(', ')}`);
  log(`  [agent] step 3/5 runaway LLM retries: ${outcomes.join(' -> ')}`);
  await sleep(300);

  // Stage 3b — failing MCP tool retried until the loop breaker trips.
  const loopTripped = await runFailingToolLoop();
  if (!loopTripped) throw new Error('loop breaker did not trip on repeated failing tool calls');
  log('  [agent] step 3b/5 failing MCP tool retried: -32000 x3 -> -32003 BLACKBOX_LOOP_DETECTED on the 4th identical call');
  await sleep(300);

  // Stage 4 — destructive shell call through bbox mcp-shim; frozen by the approval gate.
  log('  [agent] step 4/5 calling shell.exec("rm -rf ./sandbox-prod") through bbox mcp-shim — waiting for the human decision...');
  const outcome = await runDestructiveCall();
  if (outcome !== 'denied') throw new Error(`destructive call was NOT denied (outcome: ${outcome})`);
  log('  [agent] step 4/5 operator decision: BLACKBOX_APPROVAL_DENIED (-32002) — the command never reached the MCP server');
  return 0;
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    log(`  [agent] ERROR: ${err && err.message ? err.message : String(err)}`);
    process.stderr.write(`[demo-agent] ERROR: ${err && err.stack ? err.stack : String(err)}\n`);
    process.exit(1);
  });
