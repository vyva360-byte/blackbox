# BLACKBOX Proxy Benchmarks

Measured by `scripts/bench-proxy.ps1`: SSE chunk pass-through overhead of `bbox proxy`
(Tokio/Axum streaming tee, policy `observe`) versus calling the same mock OpenAI-compatible
SSE upstream directly. Threshold: **p95 < 4 ms per chunk**.

## Methodology

1. `scripts/bench/upstream.mjs` starts a local mock OpenAI-compatible SSE upstream and emits
   `N` content chunks (`data: {... "delta":{"content":"tok<i> "} ...}`) spaced by
   `--interval-ms` (default 2 ms), followed by a usage chunk and `data: [DONE]`. Every content
   chunk carries `sent_at_ms`, a high-resolution send timestamp on the host-wide monotonic
   clock (`performance.timeOrigin + performance.now()`).
2. `bbox proxy --policy observe --budget 100 --no-ui` listens on a free loopback port and
   forwards `/v1/openai/v1/chat/completions` to the mock upstream
   (`BBOX_UPSTREAM_OPENAI=http://127.0.0.1:<mock-port>`).
3. `scripts/bench/client.mjs` sends the identical streaming request directly and through the
   proxy, alternating pairs, after one warm-up pair. For every content chunk it records the
   arrival time and computes the chunk's **transit delay** =
   `(client arrival on the same host clock) - sent_at_ms`. Upstream send-side timer jitter
   cancels out because each chunk's delay is measured against its own send time instead of
   comparing two independent runs by index. (Chunks travel over loopback as complete SSE
   events; the proxy holds only an incomplete event until its `\n\n` boundary.)
4. Reported numbers are p50 / p95 / p99 of the per-chunk **overhead** =
   `proxy transit delay - direct transit delay` for each chunk index (linear-interpolated
   percentiles, in milliseconds), plus time-to-first-token and total-duration deltas. The
   client JSON also keeps the raw transit-delay summaries and the naive arrival-index delta
   (`arrival_index_delta_ms`) as a diagnostic.
5. Single-process local loopback measurement, sequential requests. No TLS, no real provider
   network latency. Because the method compares timestamps from two processes on the same
   host, keep the benchmark helpers and the client on one machine. Use `-Chunks`, `-Requests`,
   `-IntervalMs` to tune. Add `-Enforce` to exit non-zero when p95 >= 4 ms (used by CI).

```powershell
pwsh -File ./scripts/bench-proxy.ps1
# or:
pwsh -File ./scripts/bench-proxy.ps1 -Chunks 300 -Requests 10 -Enforce
```

## Results

Results below are written automatically by `scripts/bench-proxy.ps1` (newest run first).
The environment string, chunk count, request-pair count and timings come from the real
release binary on the machine that ran the script.

<!-- BENCH:START -->
_Last run: 2026-12-23 07:40 UTC via `scripts/bench-proxy.ps1`._

| Date (UTC) | Environment | Chunks / request | Requests | p50 overhead | p95 overhead | p99 overhead | Budget | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| 2026-12-23 07:40 | Ubuntu 24.04.5 LTS, 4 vCPU, Node v24.22.1, bbox 1.0.0 | 200 | 5 | 0.09 ms | 0.36 ms | 1.24 ms | p95 < 4 ms | ✅ PASS |
<!-- BENCH:END -->
