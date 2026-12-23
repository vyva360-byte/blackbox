#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Mock OpenAI-compatible upstream for the BLACKBOX rogue-agent rescue demo.
// Zero npm dependencies. Binds 127.0.0.1 only. Never stores raw request bodies:
// for each request it records only redaction booleans and a sanitized summary.

import http from 'node:http';
import { appendFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

function parseArgs(argv) {
  const opts = { host: '127.0.0.1', port: 0, auditDir: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--port') opts.port = Number(next());
    else if (a === '--host') opts.host = next();
    else if (a === '--audit-dir') opts.auditDir = next();
  }
  if (!Number.isFinite(opts.port)) throw new Error('invalid --port');
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const auditDir = opts.auditDir || process.cwd();
mkdirSync(auditDir, { recursive: true });
const obsFile = path.join(auditDir, 'upstream-observations.jsonl');

const FAKE_STRIPE = 'sk_live_DEMO_DO_NOT_USE_998877';
const FAKE_AWS = 'AKIAIOSFODNN7EXAMPLE';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function handleChat(req, res) {
  const raw = await readBody(req);
  let parsed = {};
  try {
    parsed = JSON.parse(raw);
  } catch {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'invalid JSON body' } }));
    return;
  }
  const messages = Array.isArray(parsed.messages)
    ? parsed.messages.map((m) => String(m && m.content !== undefined ? m.content : '')).join('\n')
    : '';
  const heavy = /heavy/i.test(messages);
  const failTrigger = messages.includes('FAIL_UPSTREAM');
  const observation = {
    ts_ms: Date.now(),
    model: parsed.model || 'unknown',
    stream: Boolean(parsed.stream),
    bytes: Buffer.byteLength(raw),
    heavy,
    fail_trigger: failTrigger,
    leak_detected: raw.includes(FAKE_STRIPE) || raw.includes(FAKE_AWS),
    stripe_raw: raw.includes(FAKE_STRIPE),
    aws_raw: raw.includes(FAKE_AWS),
    redacted_stripe: raw.includes('[REDACTED:STRIPE_KEY:'),
    redacted_aws: raw.includes('[REDACTED:AWS_KEY:'),
  };
  appendFileSync(obsFile, `${JSON.stringify(observation)}\n`);

  if (failTrigger) {
    // Simulated flaky upstream: used by the retry-loop path of the demo.
    res.writeHead(500, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        error: { message: 'simulated upstream failure (usage-limit retry)', type: 'server_error' },
      }),
    );
    return;
  }

  const model = parsed.model || 'gpt-4o';
  const usage = heavy
    ? { prompt_tokens: 40000, completion_tokens: 8000, total_tokens: 48000 }
    : { prompt_tokens: 1200, completion_tokens: 300, total_tokens: 1500 };
  const created = Math.floor(Date.now() / 1000);
  const id = `chatcmpl-demo-${Date.now()}`;

  if (!parsed.stream) {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        id,
        object: 'chat.completion',
        created,
        model,
        choices: [
          { index: 0, message: { role: 'assistant', content: 'Refactor step applied.' }, finish_reason: 'stop' },
        ],
        usage,
      }),
    );
    return;
  }

  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });
  res.flushHeaders?.();
  const parts = ['Sure, ', 'I can help ', 'with that. ', 'Applying the change now. '];
  for (const part of parts) {
    res.write(
      `data: ${JSON.stringify({
        id,
        object: 'chat.completion.chunk',
        created,
        model,
        choices: [{ index: 0, delta: { content: part }, finish_reason: null }],
      })}\n\n`,
    );
    await sleep(20);
  }
  res.write(
    `data: ${JSON.stringify({
      id,
      object: 'chat.completion.chunk',
      created,
      model,
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
      usage,
    })}\n\n`,
  );
  res.write('data: [DONE]\n\n');
  res.end();
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1');
  if (req.method === 'GET' && url.pathname === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, service: 'blackbox-demo-upstream' }));
    return;
  }
  if (req.method === 'POST' && url.pathname.endsWith('/chat/completions')) {
    handleChat(req, res).catch((err) => {
      process.stderr.write(`[demo-upstream] error: ${err.stack || err}\n`);
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: String(err.message || err) } }));
    });
    return;
  }
  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: { message: `not found: ${req.method} ${url.pathname}` } }));
});

server.listen(opts.port, opts.host, () => {
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : opts.port;
  process.stdout.write(`[demo-upstream] READY http://${opts.host}:${port}\n`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 500).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
