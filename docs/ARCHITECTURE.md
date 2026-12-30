# BLACKBOX Architecture

> **BLACKBOX (`bbox`)** is a local-first **flight recorder, policy firewall, DLP redactor, human
> approval gate, and atomic rollback engine** for autonomous AI agents. It ships as one Apache-2.0
> Rust binary with embedded SQLite and an embedded web inspector. The optional commercial control
> plane lives in a separate private repository (`blackbox-cloud`, All Rights Reserved).

## 1. Design principles

| Principle | Implementation |
| --- | --- |
| Local-first, zero services | Embedded SQLite (WAL) + content-addressed blob store under `~/.blackbox` (override with `BBOX_HOME`). No Docker/Redis/Postgres. |
| Single static-style binary | All UI assets embedded with `rust-embed`; TLS via `rustls` + OS root store (`rustls-native-certs`). |
| Zero telemetry | No analytics, update checks, crash reporting or phone-home. Outbound connections happen only to LLM upstreams you proxy to (and opt-in cloud approval endpoints when `BBOX_CLOUD_URL`/`BBOX_CLOUD_TOKEN` are set). |
| Streaming by default | SSE responses are forwarded chunk-by-chunk with a tee to the usage parser and DLP redactor. A full LLM response is never buffered before the first bytes are sent. |
| Clean-room licensing | Every crate dependency is MIT / Apache-2.0 / ISC / BSD-2/3-Clause (plus `Unicode-3.0` for `unicode-ident` and `CC0-1.0` for `notify`), enforced by `cargo deny check licenses` (`deny.toml`). |
| Fail-closed safety | Budget, loop and approval limits freeze the action, not the other way around. Approval timeouts resolve as DENY. |
| Reversible by construction | Baseline file contents are content-addressed before the session. Rewind restores originals, recreates deletions, and moves newly created files to a recoverable trash folder instead of deleting them. |
| Loopback-only | Proxy, API and web inspector bind `127.0.0.1` by default. |

## 2. Crate map

```
bbox-core  ◄── bbox-policy  ◄── bbox-proxy  ◄── bbox-ui
    ▲              ▲                 ▲              ▲
    └──────── bbox-snapshot          └────────── bbox-cli (depends on all)
```

| Crate | Responsibility |
| --- | --- |
| `bbox-core` | Domain types (`Session`, `EventRecord`, `PolicyAction`, `CostBreakdown`, …), SHA-256 helpers, hash-chained SQLite WAL ledger, approvals/files/versions tables, model pricing table. No workspace dependencies. |
| `bbox-policy` | `blackbox.yaml` schema and presets (`observe`, `balanced`, `strict`), ordered rule evaluation, DLP secret redactor, spend/loop circuit-breaker state, approval manager, policy fixture runner. |
| `bbox-proxy` | Axum/Tokio HTTP proxy for LLM providers, SSE usage parser and streaming tee, MCP stdio shim (`bbox mcp-shim`), optional cloud approval bridge. |
| `bbox-snapshot` | Workspace manifest, content-addressed blob store, filesystem watcher, unified diff, atomic rewind with step/dry-run and NTFS retry handling. |
| `bbox-ui` | Embedded obsidian/solar-orange Local Web Inspector assets + local JSON/SSE API, merged with proxy routes. |
| `bbox-cli` | The `bbox` binary: `wrap`, `proxy`, `log`, `diff`, `rewind`, `policy`, `ui`, `doctor`, `export`, `approve`, `mcp-shim`, and hidden test helpers. |

## 3. Data model (`~/.blackbox/ledger.db`)

SQLite is opened in **WAL** mode with a 5 s busy timeout so the CLI, MCP shim, web UI and wrapped
processes can share one ledger across processes.

| Table | Purpose |
| --- | --- |
| `sessions` | `id`, `harness`, `cwd`, `started_at`, `ended_at`, `status` (`active`/`completed`/`failed`/`halted`), `total_tokens_in`, `total_tokens_out`, `total_cost_usd`, `policy_hash`. |
| `events` | Append-only flight-recorder events: `seq`, `session_id`, `ts_ms`, `kind`, `provider`, `model`, `tool_name`, `payload_json`, `redacted_count`, `decision`, `tokens_in`, `tokens_out`, `cost_usd`, `prev_hash`, `event_hash`. |
| `chain_heads` | Per-session anchor: last `head_hash` and `event_count`, updated in the same transaction as each append. Detects truncated tails. |
| `approvals` | Cross-process approval requests: `id`, `session_id`, timestamps, `tool_name`, `summary`, `risk_reason`, `payload_json`, `rule_name`, `status` (`pending`/`approved`/`denied`/`timed_out`), `decision` (`allow_once`/`allow_session`/`deny`), `decided_by`, `decided_at_ms`. |
| `file_snapshots` | One row per tracked path: baseline state (`present`/`absent`), `sha256_before`, `mode_before`, latest `state_after`, `sha256_after`, `captured_at`. |
| `file_versions` | Point-in-time file versions captured during the session, enabling `bbox rewind --step <seq>`. |
| `meta` | Schema version and small key/value settings. |

### 3.1 Hash chain

Every event is appended inside a `BEGIN IMMEDIATE` transaction:

```
seq        = max(seq) + 1                  (global, monotonic)
prev_hash  = previous event_hash of the session, or GENESIS_HASH (64 zeros)
event_hash = sha256_hex( prev_hash || seq || ts_ms || kind || payload_json )
```

The parts are concatenated directly as strings. `payload_json` is the **redacted** payload — raw
secrets never reach the ledger. Token and cost totals on `sessions` are incremented in the same
transaction.

`Ledger::verify_chain(session_id)` re-computes every hash and link, then compares the final hash and
count against `chain_heads`. Any modified payload, broken link, deleted event or forged tail fails
verification. `bbox doctor --verify-chain`, the Web UI chain badge, `bbox log`, `bbox export` and
`bbox doctor` expose this check.

### 3.2 Model pricing

`bbox-core::pricing::PricingTable` embeds per-million-token input/output prices for OpenAI,
Anthropic, Google Gemini, xAI Grok, DeepSeek and AWS Bedrock models. Entries match by provider and
case-insensitive model substring (longest pattern first). `pricing:` overrides in `blackbox.yaml`
take priority. Unknown models use a conservative **$1.00 / $3.00 per 1M tokens** fallback and are
flagged `matched_pricing: false` in the `CostBreakdown`.

## 4. Policy engine (`bbox-policy`)

### 4.1 `blackbox.yaml`

```yaml
version: 1
profile: balanced
budget:
  max_session_usd: 5.0        # hard cap: proxy returns HTTP 402 BLACKBOX_BUDGET_EXCEEDED
  max_single_call_usd: 1.5
  warn_at_percent: 70
loop_breaker:
  max_identical_tool_calls: 4 # 4th identical call inside the window trips the breaker
  max_consecutive_errors: 5
  window_secs: 60
dlp:
  redact_secrets: true
  entropy_threshold: 4.5
  min_entropy_token_len: 32
approvals:
  timeout_secs: 120
  fail_closed: true
rules:
  - name: destructive_shell_gate
    command_regex: '(?i)...'
    action: ask_human          # allow | redact | ask_human | block
    reason: "Destructive or irreversible shell command"
pricing: []                    # optional PricingEntry overrides
```

**Presets** (`--policy observe|balanced|strict`, or `bbox policy init --profile …`):

| Preset | Budget (session / call) | Loop (identical / errors) | DLP | Rules posture |
| --- | --- | --- | --- | --- |
| `observe` | $100 / $25 | disabled | off | none — record-only audit mode |
| `balanced` | $5.00 / $1.50 | 4 / 5 in 60 s | on | `ask_human` before destructive shell, Cloudflare/DNS mutations, Stripe/billing writes, outbound email/webhooks, writes outside the workspace |
| `strict` | $2.00 / $0.50 | 3 / 3 in 60 s | on | `block` catastrophic shell, DNS/Cloudflare mutations, outbound sends, writes outside workspace; `ask_human` before billing writes |

### 4.2 Rule matching

Rules are evaluated **in order; first match wins**; no match means `allow`. All matchers present on
a rule must match (logical AND):

| Matcher | Matches against |
| --- | --- |
| `tool_name` | Tool name (comma-separated glob alternatives allowed, e.g. `fs.write*,fs.edit*`). |
| `command_regex` | Extracted command text (`command`/`cmd`/`script`/… argument, or `METHOD URL` for HTTP tools). Case-sensitive unless the regex sets `(?i)`. |
| `path_glob` | Any extracted path argument (`path`, `file`, `file_path`, `paths[]`, …), comma-separated glob alternatives. |
| `domain_glob` | Host extracted from a `domain`/`host` argument or URL in `url`/`command`, comma-separated glob alternatives. |
| `methods` | HTTP method extracted from `method` argument or `-X POST` / `--request` / `-Method` in commands. |
| `path_outside_workspace` | `true` matches when any extracted path resolves outside the session workspace root (lexical normalization, works with relative `../` paths). |

An `allow` rule short-circuits later rules; `redact` allows the call but forces DLP redaction on its
arguments even if `dlp.redact_secrets` is off.

### 4.3 DLP secret redactor

Applied to text and JSON arguments before egress to external LLMs (requests) and before relaying
LLM responses back to the agent. Replaced secrets become deterministic tokens
`[REDACTED:<KIND>:<sha8>]` where `sha8` is the first 8 hex characters of `sha256(secret)`. The raw
secret is never persisted.

| Kind | Detects |
| --- | --- |
| `PEM_KEY` | `-----BEGIN … PRIVATE KEY-----` blocks |
| `JWT` | Three-segment `eyJ…` JWTs |
| `ANTHROPIC_KEY` | `sk-ant-…` API keys |
| `STRIPE_KEY` | `sk_live_…`, `sk_test_…`, `rk_live_…`, `rk_test_…` |
| `GITHUB_TOKEN` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` tokens |
| `AWS_KEY` / `AWS_SECRET` | `AKIA…`/`ASIA…` access key IDs and `aws_secret_access_key = …` assignments |
| `CF_TOKEN` | Cloudflare API token assignments |
| `OPENAI_KEY` | `sk-…`, `sk-proj-…`, `sk-svcacct-…`, `sk-admin-…` keys |
| `HIGH_ENTROPY` | Base64/hex-like runs of at least `min_entropy_token_len` characters whose Shannon entropy is ≥ `entropy_threshold` (4.5 bits/char) |

Overlapping matches are resolved into non-overlapping spans before replacement. Redaction counts
are stored on events (`redacted_count`) and shown in the timeline, spend counters and exports.

### 4.4 Loop and spend circuit breakers

- **Spend:** before forwarding a proxied request, the engine compares the session's accumulated
  cost against `budget.max_session_usd`. When spent ≥ cap, the proxy logs a blocked event and returns
  HTTP **402** with `{"error":{"code":"BLACKBOX_BUDGET_EXCEEDED", …}}` without contacting the upstream.
- **Identical tool calls:** `LoopBreaker` hashes (tool name + arguments) and counts occurrences in a
  sliding `window_secs` window. Reaching `max_identical_tool_calls` trips the breaker (sticky until
  reset). With the default 4, the 4th identical call is blocked.
- **Consecutive errors:** consecutive failed tool results or failed LLM upstream calls reaching
  `max_consecutive_errors` trips the breaker; a success resets the counter. Tripped circuits block
  further calls with HTTP **429** `BLACKBOX_LOOP_DETECTED` or JSON-RPC `BLACKBOX_LOOP_DETECTED`.

### 4.5 Approval manager and state machine

```
             ┌───────────── decide(allow_once | allow_session) ─────────────► approved
request() ──►│ pending ────► decide(deny) ─────────────────────────────────► denied
             └─────────────► timeout / expires_at_ms reached (fail-closed) ─► timed_out (decision=deny)
```

- Requests are persisted in SQLite by `ApprovalManager::request`, using `approvals.timeout_secs`
  (or `--budget`-equivalent session overrides) to compute `expires_at_ms`.
- Decisions are written through `Ledger::decide_approval`: only a `pending` approval can transition
  (a second decision returns `Conflict` → HTTP 409). `halt: true` / "Deny & Halt" also sets the
  session status to `halted`.
- Waiters poll the ledger (every 50 ms by default), so decisions made in another process — the Web
  Inspector, `bbox approve`, a cloud adapter, or the interactive terminal — are observed by the
  MCP shim immediately.
- The first decision wins; a timeout marks the row `timed_out` with `decision = deny`.

### 4.6 Policy tests

`bbox policy test --file <yaml> --fixture <json>` evaluates a fixture of synthetic tool calls against
the policy (including DLP) and compares actual vs. expected decisions, optional rule names and
redaction counts. Exit code is 0 only when every call matches.

## 5. Proxy, streaming tee and MCP shim (`bbox-proxy`)

### 5.1 Routes

| Route | Upstream (default) | Override env |
| --- | --- | --- |
| `/v1/openai/*` | `https://api.openai.com/*` | `BBOX_UPSTREAM_OPENAI` |
| `/v1/anthropic/*` | `https://api.anthropic.com/*` | `BBOX_UPSTREAM_ANTHROPIC` |
| `/v1/gemini/*` | `https://generativelanguage.googleapis.com/*` | `BBOX_UPSTREAM_GEMINI` |
| `/v1/xai/*` | `https://api.x.ai/*` | `BBOX_UPSTREAM_XAI` |
| `/v1/openrouter/*` | `https://openrouter.ai/api/*` | `BBOX_UPSTREAM_OPENROUTER` |
| `/v1/bedrock/*` | `https://bedrock-runtime.us-east-1.amazonaws.com/*` | `BBOX_UPSTREAM_BEDROCK` |
| `GET /health` | local health JSON | — |
| `/api/*`, `/` | Local Web Inspector API + embedded UI (when UI is enabled) | — |

The provider strip prefix is removed and the remaining path + query is appended to the configured
base URL, so harnesses only need their base URL pointed at `http://127.0.0.1:<port>/v1/<provider>/…`.
Hop-by-hop headers (`host`, `content-length`, `connection`, `transfer-encoding`, …) are not
forwarded; `accept-encoding` is forced to `identity` so streaming bodies remain parseable.

### 5.2 Request flow

```
harness ──HTTP──► bbox proxy (127.0.0.1:4242)
                   │ 1. session halted?          ──► 423 BLACKBOX_SESSION_HALTED
                   │ 2. budget exceeded?         ──► 402 BLACKBOX_BUDGET_EXCEEDED (logged)
                   │ 3. loop/circuit open?       ──► 429 BLACKBOX_LOOP_DETECTED (logged)
                   │ 4. DLP redact request body  ──► [REDACTED:…] tokens, count kept
                   │ 5. forward to provider (reqwest + rustls)
                   │ 6. stream response back immediately
                   │      ├─ tee chunk → SSE usage parser (tokens, tool calls, text)
                   │      └─ tee chunk → DLP stream redactor (complete SSE events)
                   │ 7. on completion: price usage → append chained ledger event
                   │      → update session totals → publish bus event to UI
                   ▼
harness ◄──SSE chunks (never buffered end-to-end)──┘
```

- **Request body:** buffered (bounded) to parse `model`, redact secrets and forward to the upstream.
- **Streaming response:** the response returns immediately with headers; a background task reads
  upstream chunks, passes each through an event-boundary DLP buffer (holds an incomplete SSE event
  until `\n\n`, then redacts and forwards), tees bytes to the usage parser, and records one
  `llm_call` event when the stream ends. Chunk timing is preserved; forwarding does not wait for the
  final `[DONE]`.
- **Non-streaming responses:** read (bounded), parsed for usage, DLP-redacted, priced, logged and
  returned with adjusted headers.
- **Upstream errors:** relayed with their original status, logged as error events, and counted toward
  the consecutive-error circuit breaker; upstream transport failures return 502 with
  `BLACKBOX_UPSTREAM_ERROR`.
- **Usage extraction:** OpenAI chat/responses (`usage.prompt_tokens`/`completion_tokens`,
  `response.usage.input_tokens`/`output_tokens`), Anthropic (`message_start.message.usage.input_tokens`,
  `message_delta.usage.output_tokens`), Gemini (`usageMetadata.promptTokenCount` /
  `candidatesTokenCount`), plus non-streaming JSON equivalents. When a provider omits usage, tokens
  are estimated from character counts (`ceil(chars / 4)`) and flagged `estimated`/`mixed`.

### 5.3 MCP stdio shim (`bbox mcp-shim -- <command> [args…]`)

```
agent ──JSON-RPC lines──► bbox mcp-shim ──JSON-RPC lines──► MCP server child process
                           │  intercepts tools/call & resources/read
                           │  loop check → policy rule → DLP → approval gate
                           │  logs events to SQLite, never writes logs to stdout
                           ▼
agent ◄──forwarded responses / synthetic JSON-RPC errors──┤
```

1. Non-tool traffic (`initialize`, `tools/list`, notifications) is forwarded unchanged.
2. For `tools/call` and `resources/read` the shim extracts the tool name and arguments, updates the
   identical-call loop counter, and evaluates `blackbox.yaml`.
   - **`block`** → synthetic JSON-RPC error `-32001 BLACKBOX_POLICY_BLOCK` with `{rule, reason}`;
     nothing is sent to the child.
   - **`ask_human`** → if the rule/tool is already in the shim's per-session allow list, continue;
     otherwise create an approval row, print a challenge to **stderr**, optionally dispatch it to
     the cloud bridge, and wait for the decision. `allow_once` forwards this call; `allow_session`
     also adds the rule to the session allow list; `deny`/timeout returns JSON-RPC error
     `-32002 BLACKBOX_APPROVAL_DENIED`.
   - **`allow` / `redact`** → secrets in the arguments are redacted (forced for `redact`) and the
     sanitized line is forwarded.
3. The child's response is relayed back, classified as success or error (JSON-RPC `error` or
   `result.isError`), fed back into the loop breaker, and logged as a `tool_call` event.
4. All human-readable logs go to stderr or SQLite so the JSON-RPC stdout channel stays clean.

The optional **cloud approval bridge** activates only when both `BBOX_CLOUD_URL` and
`BBOX_CLOUD_TOKEN` are set: the shim POSTs `/v1/approvals/request` to the cloud control plane and
long-polls `/v1/approvals/:id/wait`, then writes any remote decision into the local ledger as
`actor = cloud:<adapter>`. Local UI and terminal decisions remain valid and whichever arrives first
wins. With the variables unset, the OSS binary makes no cloud calls at all.

## 6. Shadow filesystem and rewind (`bbox-snapshot`)

### 6.1 Lifecycle

1. **`begin_session`** walks the workspace (respecting `.gitignore`, `.blackboxignore`, and default
   excludes: `.git`, `node_modules`, `target`, build/dist caches, files > 50 MB, symlinks). Each
   tracked file is hashed (SHA-256) and stored as a content-addressed blob at
   `~/.blackbox/blobs/<first2>/<sha256>`; a `file_snapshots` baseline row and a baseline
   `file_versions` entry are written.
2. **Watcher / refresh**: `notify` watches the workspace recursively; a debounced background thread
   calls `refresh()`, which rescans and records created files (`state_before=absent`), modifications
   (`state_after=present` + new hash) and deletions (`state_after=absent`), appending `file_versions`
   rows for point-in-time recovery. `bbox diff`/`rewind` also refresh on demand.
3. **`bbox diff <session|latest>`** compares current workspace content with the baseline (or with
   the state at `--step <seq>`): unified diffs for modified files, full additions for created files
   and removals for deleted files; binary files are reported as binary. `--json` returns structured
   file lists and stats.
4. **`bbox rewind <session|latest> [--step <seq>] [--dry-run]`**:
   - baseline-present files that differ or are missing are restored from their blob via a staged
     temp file in the same directory + atomic rename, preserving file mode;
   - baseline-absent files (created during the session) are **moved** to
     `~/.blackbox/rewound/<session-id>/<relative path>` (never deleted; collisions get a suffix);
   - deleted baseline files are recreated;
   - with `--step <seq>`, the target is the newest `file_versions` state captured at or before that
     event's timestamp (or baseline if none), so the workspace is restored to an earlier point, not
     just session start;
   - `--dry-run` computes and prints the action plan without touching disk;
   - the report includes counts, per-path actions, elapsed milliseconds and a `workspace_clean`
     confirmation.

### 6.2 Windows NTFS hardening

Restore operations go through a retry-with-exponential-backoff helper (5 attempts, ~40 ms →
640 ms on transient lock/permission/busy errors). On Windows this covers sharing violations
(`ERROR_SHARING_VIOLATION` 32, `ERROR_LOCK_VIOLATION` 33, `ERROR_ACCESS_DENIED` 5) that occur when
an editor, language server or indexer briefly holds a file open. If all attempts fail, the error
names the path and explains that another process holds a lock. `scripts/test-rewind-ntfs.ps1`
exercises create + modify + delete + rewind in a temp workspace.
Archive publication/removal instead fails on an I/O error rather than silently
retrying a path operation after its validation.

## 7. Local Web Inspector and API (`bbox-ui`)

Served on `http://127.0.0.1:4242` (or `--port`) from assets embedded in the binary via
`rust-embed` — HTML, CSS, JS and fonts; no external CDN requests are required. Visual language:
obsidian backgrounds (`#010207`, `#0E111A`, `#141927`), solar-orange accents (`#FF8A3D`), Plus
Jakarta Sans + JetBrains Mono typography.

| Method & path | Description |
| --- | --- |
| `GET /` | Embedded single-page inspector (live timeline, spend gauge, counters, approval cards, session history, diff viewer, chain badge, rollback button). |
| `GET /api/health` | `{status:"ok"}` |
| `GET /api/status` | Current session, policy hash, budget/spend, counters, ledger path, telemetry=false. |
| `GET /api/sessions` | Session list with event/tool/LLM counts, redactions, chain validity, pending approvals. |
| `GET /api/sessions/:id` | Session detail + events + chain verification + pending approvals. |
| `GET /api/sessions/:id/events?last=N` | Ledger events (ascending `seq`). |
| `GET /api/sessions/:id/diff?step=<seq>` | Structured + unified diff for the session workspace. |
| `POST /api/sessions/:id/rewind` | Preview: `{dry_run:true, step?}` returns report + `plan_id` + `expires_in_ms`. Confirm: `{dry_run:false, step?, plan_id}` for that exact preview; stale/missing receipts return 409. |
| `GET /api/approvals?session_id=&status=` | List approvals (e.g. `status=pending`). |
| `POST /api/approvals/:id/decision` | Body `{decision:"allow_once"\|"allow_session"\|"deny", actor?, halt?}`. 404 unknown, 409 already decided. |
| `POST /api/sessions/:id/halt` | Marks the session `halted` (proxy rejects further LLM calls with 423). |
| `GET /api/stream` | Server-Sent Events: `hello`, live ledger/approval bus events, periodic keepalive. |
| `/v1/{provider}/*`, `GET /health` | Proxy routes on the same listener so a wrapped agent and the inspector share `:4242`. |

**Rollback API compatibility:** old clients that sent an empty body or
`{dry_run:false}` now receive `409 REWIND_PLAN_REQUIRED` rather than modifying
the workspace. Migrate to a fresh preview, display/review its actions, then
send its `plan_id` with the same session and step. Receipts live in this
Inspector runtime only, expire after 60 seconds, have a bounded 64-entry
store, and are consumed on attempted confirmation (including uncertainty).
Unknown, expired, used, wrong-session/step or changed-state plans require a
new preview; do not retry a previous id. The local API trust boundary is
unchanged: a receipt is correlation, not user authentication.

The guarded engine compares the canonical workspace path and physical Unix
directory identity (device + inode), session, step, snapshot history, current
eligible file contents/modes/absence and resolved target hashes under one
shared workspace-operation lock in the current BLACKBOX process. A replaced
directory with a different physical identity is rejected even when the
canonical path and eligible file contents match.
The physical directory identity is checked again before each action.
Guarded HTTP previews fail closed with `409 REWIND_IDENTITY_UNAVAILABLE` on
non-Unix platforms (including Windows) or when a physical identity cannot be
obtained. This Linux preview does not claim macOS or Windows native support;
Windows needs a verified native handle identity before guarded HTTP receipts
can be enabled. Tracked files that cannot be safely observed (such as oversized
or symlink targets) fail closed; paths are rechecked immediately
before each action. This does **not** lock external editors or independent
BLACKBOX processes, nor make a multi-file rewind a filesystem transaction.
Pause other writers; interruption may leave some completed actions, so
inspect the original workspace before retrying. Device/inode numbers are
filesystem identities, not durable authentication or a lease; inode reuse
after deletion and noncooperating rename races are not claimed prevented.
Archive destination preflight checks each intended directory prefix (including
BLACKBOX home), refuses symlinks/reparse points and non-directory objects,
and plans a fresh destination before any workspace write. Existing regular
archive copies keep their suffix behavior. The guarded receipt binds the
chosen archive destinations; later collisions require a fresh preview.
An in-process archive lock covers cooperating engines, including distinct
workspaces. Archive publication uses create-only links, with create-new
staging for cross-device copies; source removal follows successful publication
and content checks. Unsupported hard-link filesystems fail closed. Failed
operations may retain a copy or scratch file; inspect both locations before
retrying. These are path-based checks, not directory-handle confinement:
noncooperating prefix replacements between checks and operations remain a
race. Keep BLACKBOX home trusted and pause other writers. Explicit
CLI `bbox rewind` and its `--dry-run` option retain their existing operator contract;
the plan receipt is required for the HTTP API only.

The UI JavaScript refreshes state on SSE events and also polls periodically, so an inspector started
as a separate process still reflects sessions written by another `bbox` process through SQLite.

## 8. CLI orchestration (`bbox-cli`)

`bbox wrap` is the primary entry point:

1. Resolve the policy (`--policy` preset or YAML path), apply `--budget` override, persist the
   effective YAML under `<BBOX_HOME>/sessions/<session-id>/policy.yaml` so the MCP shim enforces the
   exact same policy.
2. Create the session row and (unless disabled) start `SnapshotEngine::begin_session` + watcher.
3. Build shared state (ledger, policy engine, approval manager, event bus, HTTP client, upstream
   map), bind the local server (`--port`, `0` chooses an ephemeral port) serving proxy + UI (or proxy
   only with `--no-ui`).
4. Spawn the harness/command with injected environment: `BBOX_SESSION_ID`, `BBOX_HOME`,
   `BBOX_PROXY_URL`, `BBOX_POLICY_FILE`, `BBOX_WORKSPACE`, `OPENAI_BASE_URL`,
   `ANTHROPIC_BASE_URL`, `GEMINI_API_BASE_URL`, `XAI_BASE_URL`, `OPENROUTER_BASE_URL`.
5. While the child runs: refresh snapshots, and (when a TTY is available) prompt for pending
   approvals. On exit: stop watcher/server, end the session (`completed`/`failed`/`halted`), print a
   summary card (cost vs budget, LLM/tool calls, redactions, files touched, chain status, exact
   `bbox rewind` command) and propagate the child's exit code.

Harness names (`opencode`, `claude`, `codex`, `grok`, `hermes`, `openclaw`, `deepseek-harness`) are
auto-detected; any other executable is treated as a generic command. All harnesses receive the same
proxy base-URL environment variables.

Other commands: `proxy` (standalone proxy+UI, `--dry-run-smoke` self-test), `ui` (`--headless-smoke`),
`log` (human/JSON event view), `diff`, `rewind`, `policy init|validate|test`, `doctor`
(`--verify-chain`, `--audit-egress`), `export` (session export with `digest`), `approve`, and
`mcp-shim`.

`bbox doctor --audit-egress` reports the runtime egress posture: telemetry disabled, configured
upstream destinations, cloud bridge disabled unless explicitly enabled by environment, loopback
bindings, and SQLite WAL health.

## 9. Security and threat model

| Threat | Mitigation |
| --- | --- |
| Secret exfiltration through prompts/LLM requests | DLP redaction of requests (and streamed responses) before egress; only redacted payloads are logged. |
| Runaway agent cost | Hard session cap checked before every proxied request; HTTP 402 stops spend; per-model pricing with conservative fallback for unknown models. |
| Destructive or out-of-scope tool actions | Ordered policy rules for destructive shell, force push, SQL drops, DNS/Cloudflare, billing/Stripe, outbound email/webhooks and writes outside the workspace; `ask_human`/`block` actions enforced in the MCP shim. |
| Bypassing human approval | Approvals live in SQLite with a single pending→decided transition; timeouts fail closed; sessions can be halted; the skill instructs agents never to route around gates. |
| File damage | Pre-session content-addressed baseline, per-change versions, dry-run preview, recoverable trash for new files, verification via `bbox diff`/rewind report. |
| Ledger tampering | SHA-256 hash chain + anchored head/count per session; `verify_chain` detects edits, reordering and truncation. The ledger is local, so an attacker with file access can rewrite the whole chain, but cannot do so silently without breaking the anchor unless they also rewrite `chain_heads`; exports carry the chain head/digest for external attestation. |
| Network exposure | Proxy/UI bind `127.0.0.1`; no auth is required because only local processes can connect. Do not bind to a public interface. |
| Telemetry/distrust | Zero telemetry by design; no analytics code; optional cloud bridge is opt-in via explicit env vars. |
| License contamination | `deny.toml` allow-list + CI `cargo deny check licenses`; clean-room implementation; cloud code is a separate private repo. |

**Known limitations.** DLP is deterministic pattern + entropy detection, not a semantic classifier;
it can miss novel secret formats or over-redact random high-entropy strings. The proxy only covers
traffic whose base URLs are injected (`bbox wrap`) or explicitly pointed at it. Policy rules operate
on tool arguments (commands, paths, domains) and do not sandbox arbitrary binaries at the OS level;
they are evaluated by the MCP shim, while the HTTP proxy applies DLP, budget, upstream-failure
circuit breaking and session halt but not tool rules. The loop breaker state is in memory per
proxy or shim process: restarting a process resets a tripped breaker (the ledger still records the
blocked events). SQLite WAL files should be copied together with the ledger (`bbox doctor`/checkpoint)
when backing up.

## 10. OSS and commercial cloud boundary

| Capability | OSS binary (Apache-2.0) | `blackbox-cloud` (proprietary, separate private repo) |
| --- | --- | --- |
| Proxy + MCP shim + ledger | Full, unlimited, local | Fleet aggregation / searchable audit index |
| Policy + DLP + loop/spend breakers | Local `blackbox.yaml` | Ed25519-signed org policy bundles (`GET /v1/policies/latest`) |
| Human approvals | CLI prompt, Local Web Inspector API | Discord/Slack/generic webhook adapters via `ApprovalHubDO` long-poll |
| Audit storage | Local SQLite + blobs | D1 audit index, R2 encrypted WORM replay vault (Worker-signed upload URLs) |
| Billing / access | Single operator | Stripe Checkout/Portal/webhooks, seats, org members, SOC2 CSV/JSON export, admin dashboard |

The cloud Worker exposes `/health`, `/v1/admin/bootstrap`, `/api/admin/*` (overview, sessions,
policies, approvals, members, audit export, API keys), `/v1/sync/session`, `/v1/sync/archive/:id`,
`/v1/policies/latest`, `/v1/approvals/request|:id/wait|:id/decide`, `/v1/adapters/discord|slack|webhook`,
and `/v1/billing/webhook|checkout|portal`. Session summaries are signed with HMAC-SHA256
(`X-Blackbox-Signature`), Discord interactions use Ed25519, Slack uses `v0` HMAC signatures, Stripe
uses `stripe-signature`, and policy bundles are Ed25519-signed. No cloud code or data path exists in
the OSS binary; the only integration point is the documented opt-in approval bridge and export
schema.

## 11. Performance and benchmarks

The streaming path is designed to add minimal per-chunk overhead: zero-copy chunk pass-through, a
lightweight SSE parser over `data:` lines, and event-boundary DLP buffering. `scripts/bench-proxy.ps1`
measures the real proxy against a mock SSE upstream and records p50/p95/p99 per-chunk overhead in
`docs/BENCHMARKS.md`; the budget is **p95 < 4 ms**. Each mock chunk embeds a high-resolution send
timestamp (`sent_at_ms`); the client compares the direct and proxied transit delay of every chunk
on the same host clock (loopback, two processes on one machine), so upstream timer jitter cancels
out. See `docs/BENCHMARKS.md` for methodology and the latest measured run.

## 12. Verification map

| Gate | Command |
| --- | --- |
| Format · clippy · tests · licenses · version | `pwsh -File ./scripts/verify.ps1` |
| CI matrix (Windows, Linux, macOS) | `.github/workflows/ci.yml` |
| Policy fixture | `bbox policy test --file examples/blackbox.strict.yaml --fixture tests/fixtures/rogue_session.json` |
| Rewind roundtrip (incl. NTFS script) | `cargo test -p bbox-snapshot` · `pwsh -File ./scripts/test-rewind-ntfs.ps1` |
| Proxy + UI smoke | `bbox proxy --port 4242 --dry-run-smoke` · `bbox ui --headless-smoke` |
| Zero-telemetry audit | `bbox doctor --audit-egress --verify-chain` |
| Launch demo | `pwsh -File ./examples/demo-rogue-agent/run-demo.ps1` |
| Proxy latency benchmark | `pwsh -File ./scripts/bench-proxy.ps1` |
| Cloud control plane | `blackbox-cloud/scripts/verify-cloud.ps1` |
