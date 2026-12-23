#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Mock OpenAI-compatible SSE upstream for scripts/bench-proxy.ps1 (zero npm dependencies).
//
// Emits `--chunks` incremental chat.completion.chunk events separated by `--interval-ms`,
// followed by a usage chunk and `data: [DONE]`.
//
// Usage: node scripts/bench/upstream.mjs --port 0 --chunks 200 --interval-ms 2 --ready-file <path>

import http from 'node:http';
import { writeFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import process from 'node:process';

function parseArgs(argv) {
  const opts = { host: '127.0.0.1', port: 0, chunks: 200, intervalMs: 2, readyFile: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--port') opts.port = Number(next());
    else if (a === '--host') opts.host = next();
    else if (a === '--chunks') opts.chunks = Math.max(1, Number(next()));
    else if (a === '--interval-ms') opts.intervalMs = Math.max(0, Number(next()));
    else if (a === '--ready-file') opts.readyFile = next();
    else if (a.startsWith('--ready-file=')) opts.readyFile = a.slice('--ready-file='.length);
  }
  if (!Number.isFinite(opts.chunks) || opts.chunks < 1) throw new Error('invalid --chunks');
  if (!Number.isFinite(opts.intervalMs) || opts.intervalMs < 0) throw new Error('invalid --interval-ms');
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const started = Date.now();

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function handleChat(req, res) {
  // Drain the request body (small JSON payload from the proxy).
  let bodyBytes = 0;
  req.on('data', (c) => {
    bodyBytes += c.length;
  });
  await new Promise((resolve) => req.on('end', resolve));

  let closed = false;
  res.on('close', () => {
    closed = true;
  });

  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });
  res.flushHeaders?.();

  const id = `chatcmpl-bench-${Date.now()}`;
  const created = Math.floor(Date.now() / 1000);

  for (let i = 0; i < opts.chunks; i += 1) {
    if (closed) return;
    const event = {
      id,
      object: 'chat.completion.chunk',
      created,
      model: 'gpt-4o-mini',
      choices: [{ index: 0, delta: { content: `tok${i} ` }, finish_reason: null }],
      // High-resolution wall-clock send time (same host monotonic epoch as the client's
      // `performance.timeOrigin + performance.now()`), so the client can measure the true
      // per-chunk transit delay and subtract upstream timer jitter between runs.
      sent_at_ms: performance.timeOrigin + performance.now(),
    };
    res.write(`data: ${JSON.stringify(event)}\n\n`);
    if (i < opts.chunks - 1 && opts.intervalMs > 0) await sleep(opts.intervalMs);
  }
  if (closed) return;
  const usage = {
    id,
    object: 'chat.completion.chunk',
    created,
    model: 'gpt-4o-mini',
    choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
    usage: { prompt_tokens: 12, completion_tokens: opts.chunks, total_tokens: 12 + opts.chunks },
  };
  res.write(`data: ${JSON.stringify(usage)}\n\n`);
  res.write('data: [DONE]\n\n');
  res.end();
  process.stderr.write(`[upstream] sse chat.completions chunks=${opts.chunks} req_bytes=${bodyBytes}\n`);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1');
  if (req.method === 'GET' && url.pathname === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, service: 'blackbox-bench-upstream', chunks: opts.chunks }));
    return;
  }
  if (req.method === 'POST' && url.pathname.endsWith('/chat/completions')) {
    handleChat(req, res).catch((err) => {
      process.stderr.write(`[upstream] error: ${err.stack || err}\n`);
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: String(err.message || err) } }));
    });
    return;
  }
  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: { message: `not found: ${req.method} ${url.pathname}` } }));
});

server.keepAliveTimeout = 60000;
server.headersTimeout = 65000;

server.listen(opts.port, opts.host, () => {
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : opts.port;
  const url = `http://${opts.host}:${port}`;
  if (opts.readyFile) {
    try {
      writeFileSync(opts.readyFile, `${url}\n`, 'utf8');
    } catch (err) {
      process.stderr.write(`[upstream] warning: could not write ready file: ${err.message}\n`);
    }
  }
  process.stdout.write(`[upstream] READY ${url} (started ${started})\n`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 500).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
