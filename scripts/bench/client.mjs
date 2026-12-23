#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SSE streaming latency client for scripts/bench-proxy.ps1 (zero npm dependencies, Node 18+).
//
// Sends the same streaming chat completion request directly to the mock upstream and through
// `bbox proxy`, records the arrival time of each incremental content chunk, and computes its
// transit delay (client arrival minus the chunk's embedded `sent_at_ms`). The reported
// per-chunk overhead is `proxy transit delay - direct transit delay` for each chunk index
// (p50 / p95 / p99 in milliseconds); the naive arrival-index delta is kept as a diagnostic.
// If an upstream does not embed sent_at_ms, the client falls back to arrival-index deltas.
//
// Usage:
//   node scripts/bench/client.mjs \
//     --direct-url http://127.0.0.1:PORT/v1/chat/completions \
//     --proxy-url  http://127.0.0.1:PORT/v1/openai/v1/chat/completions \
//     --chunks 200 --requests 5 --warmup 1 --json

import process from 'node:process';
import { performance } from 'node:perf_hooks';

function parseArgs(argv) {
  const opts = {
    directUrl: '',
    proxyUrl: '',
    chunks: 200,
    requests: 5,
    warmup: 1,
    timeoutMs: 60000,
    thresholdMs: 4.0,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--direct-url') opts.directUrl = next();
    else if (a === '--proxy-url') opts.proxyUrl = next();
    else if (a === '--chunks') opts.chunks = Number(next());
    else if (a === '--requests') opts.requests = Number(next());
    else if (a === '--warmup') opts.warmup = Number(next());
    else if (a === '--timeout-ms') opts.timeoutMs = Number(next());
    else if (a === '--threshold-ms') opts.thresholdMs = Number(next());
    else if (a === '--json') opts.json = true;
  }
  if (!opts.directUrl || !opts.proxyUrl) throw new Error('--direct-url and --proxy-url are required');
  if (!(opts.chunks > 0) || !(opts.requests > 0)) throw new Error('--chunks and --requests must be > 0');
  if (!(opts.warmup >= 0)) opts.warmup = 0;
  return opts;
}

function round(n, digits = 3) {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

// Linear-interpolated percentile (same convention as numpy.percentile).
function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0];
  const pos = (sorted.length - 1) * p;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  if (lo === hi) return sorted[lo];
  const frac = pos - lo;
  return sorted[lo] * (1 - frac) + sorted[hi] * frac;
}

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = samples.reduce((acc, v) => acc + v, 0);
  return {
    count: samples.length,
    min: round(sorted[0] ?? 0),
    mean: round(samples.length ? sum / samples.length : 0),
    p50: round(percentile(sorted, 0.5)),
    p95: round(percentile(sorted, 0.95)),
    p99: round(percentile(sorted, 0.99)),
    max: round(sorted[sorted.length - 1] ?? 0),
  };
}

async function runOnce(url, expectedChunks, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const started = performance.now();
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream',
      },
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        stream: true,
        stream_options: { include_usage: true },
        messages: [{ role: 'user', content: 'benchmark ping' }],
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`POST ${url} -> HTTP ${res.status} ${text.slice(0, 200)}`);
    }
    if (!res.body) throw new Error(`POST ${url} returned no body stream`);

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const tokenTimes = [];
    const tokenDelays = [];
    let buffer = '';
    let sawDone = false;

    const consumeEvent = (rawEvent) => {
      const dataLines = rawEvent
        .split(/\r?\n/)
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).trimStart());
      if (dataLines.length === 0) return;
      const payload = dataLines.join('\n').trim();
      if (!payload || payload === '[DONE]') {
        if (payload === '[DONE]') sawDone = true;
        return;
      }
      let obj;
      try {
        obj = JSON.parse(payload);
      } catch {
        return;
      }
      const choice = Array.isArray(obj.choices) ? obj.choices[0] : undefined;
      const content = choice && choice.delta ? choice.delta.content : undefined;
      if (typeof content === 'string' && content.length > 0) {
        const arrivalPerf = performance.now();
        tokenTimes.push(arrivalPerf - started);
        // True transit delay of this chunk: (client arrival on the shared host clock)
        // minus (upstream send time embedded in the chunk). The upstream timer jitter
        // cancels out when proxy delays are compared with direct delays.
        if (typeof obj.sent_at_ms === 'number' && Number.isFinite(obj.sent_at_ms)) {
          tokenDelays.push(performance.timeOrigin + arrivalPerf - obj.sent_at_ms);
        } else {
          tokenDelays.push(null);
        }
      }
    };

    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buffer.indexOf('\n\n')) !== -1) {
        const rawEvent = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        consumeEvent(rawEvent);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      // Tolerate streams that use CRLF framing with a trailing event.
      for (const rawEvent of buffer.split(/\r?\n\r?\n/)) consumeEvent(rawEvent);
    }
    const totalMs = performance.now() - started;
    if (tokenTimes.length !== expectedChunks) {
      throw new Error(
        `expected ${expectedChunks} content chunks from ${url}, received ${tokenTimes.length} (sawDone=${sawDone})`,
      );
    }
    return { tokenTimes, tokenDelays, totalMs, firstTokenMs: tokenTimes[0], sawDone };
  } finally {
    clearTimeout(timer);
  }
}

async function measurePairs(opts) {
  const arrivalDeltas = [];
  const delayDeltas = [];
  const directDelays = [];
  const proxyDelays = [];
  const ttftDeltas = [];
  const totalDirect = [];
  const totalProxy = [];
  const directChunks = [];
  const proxyChunks = [];
  let usedDelayMethod = true;
  for (let r = 0; r < opts.requests; r += 1) {
    // Direct first, then through the proxy (keeps the upstream warm and interleaved fairly).
    const direct = await runOnce(opts.directUrl, opts.chunks, opts.timeoutMs);
    const proxy = await runOnce(opts.proxyUrl, opts.chunks, opts.timeoutMs);
    const haveDelays =
      direct.tokenDelays.length === opts.chunks &&
      proxy.tokenDelays.length === opts.chunks &&
      direct.tokenDelays.every((v) => v !== null) &&
      proxy.tokenDelays.every((v) => v !== null);
    if (haveDelays) {
      for (let i = 0; i < opts.chunks; i += 1) {
        delayDeltas.push(proxy.tokenDelays[i] - direct.tokenDelays[i]);
        directDelays.push(direct.tokenDelays[i]);
        proxyDelays.push(proxy.tokenDelays[i]);
      }
      ttftDeltas.push(proxy.tokenDelays[0] - direct.tokenDelays[0]);
    } else {
      // Fallback for upstreams that do not embed sent_at_ms: compare arrival times by index.
      usedDelayMethod = false;
      ttftDeltas.push(proxy.firstTokenMs - direct.firstTokenMs);
    }
    for (let i = 0; i < opts.chunks; i += 1) {
      arrivalDeltas.push(proxy.tokenTimes[i] - direct.tokenTimes[i]);
    }
    totalDirect.push(direct.totalMs);
    totalProxy.push(proxy.totalMs);
    directChunks.push(direct.tokenTimes[opts.chunks - 1]);
    proxyChunks.push(proxy.tokenTimes[opts.chunks - 1]);
  }
  const allHaveDelays =
    usedDelayMethod && delayDeltas.length === opts.chunks * opts.requests;
  return {
    deltas: allHaveDelays ? delayDeltas : arrivalDeltas,
    arrivalDeltas,
    ttftDeltas,
    totalDirect,
    totalProxy,
    directChunks,
    proxyChunks,
    directDelays,
    proxyDelays,
    usedDelayMethod: allHaveDelays,
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  // Warm up HTTP connections, TLS-independent client pools, and the proxy's upstream pool.
  for (let w = 0; w < opts.warmup; w += 1) {
    await runOnce(opts.directUrl, opts.chunks, opts.timeoutMs);
    await runOnce(opts.proxyUrl, opts.chunks, opts.timeoutMs);
  }
  const data = await measurePairs(opts);
  const overhead = summarize(data.deltas);
  const ttft = summarize(data.ttftDeltas);
  const directTotal = summarize(data.totalDirect);
  const proxyTotal = summarize(data.totalProxy);
  const passed = overhead.p95 < opts.thresholdMs;

  const result = {
    schema: 'blackbox.bench.v1',
    generated_at: new Date().toISOString(),
    method: data.usedDelayMethod ? 'transit_delay_delta' : 'arrival_index_delta',
    chunks_per_request: opts.chunks,
    requests: opts.requests,
    warmup_requests: opts.warmup,
    threshold_ms: opts.thresholdMs,
    pass: passed,
    overhead_ms: overhead,
    ttft_overhead_ms: ttft,
    direct_total_ms: directTotal,
    proxy_total_ms: proxyTotal,
    direct_chunk_delay_ms: data.usedDelayMethod ? summarize(data.directDelays) : null,
    proxy_chunk_delay_ms: data.usedDelayMethod ? summarize(data.proxyDelays) : null,
    arrival_index_delta_ms: summarize(data.arrivalDeltas),
    direct_last_chunk_ms: summarize(data.directChunks),
    proxy_last_chunk_ms: summarize(data.proxyChunks),
  };

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    const delayLine = data.usedDelayMethod
      ? `  per-chunk transit delay (median):   direct=${result.direct_chunk_delay_ms.p50}ms proxy=${result.proxy_chunk_delay_ms.p50}ms\n`
      : '';
    process.stdout.write(
      [
        `BLACKBOX SSE proxy benchmark — ${opts.chunks} chunks x ${opts.requests} request pairs (method: ${result.method})`,
        `  per-chunk overhead (proxy - direct): p50=${overhead.p50}ms p95=${overhead.p95}ms p99=${overhead.p99}ms max=${overhead.max}ms`,
        `  time-to-first-token overhead:       median=${ttft.p50}ms p95=${ttft.p95}ms`,
        delayLine + `  total request duration (median):    direct=${directTotal.p50}ms proxy=${proxyTotal.p50}ms`,
        `  verdict: ${passed ? 'PASS' : 'WARN'} (threshold p95 < ${opts.thresholdMs}ms)`,
        '',
      ].join('\n'),
    );
  }
}

main().catch((err) => {
  process.stderr.write(`[bench-client] ERROR: ${err && err.stack ? err.stack : String(err)}\n`);
  process.exit(1);
});
