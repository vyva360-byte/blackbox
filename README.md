# 🟠 BLACKBOX

### Wireshark + Git Revert + Spend Kill-Switches for Every AI Agent.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-FF8A3D.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-single%20binary-000000.svg?logo=rust)](https://www.rust-lang.org/)
[![Zero telemetry](https://img.shields.io/badge/telemetry-zero-22C55E.svg)](#security--zero-telemetry)
[![Ledger](https://img.shields.io/badge/ledger-SQLite%20WAL%20%2B%20SHA--256-A78BFA.svg)](#how-it-works)
[![Cloud](https://img.shields.io/badge/cloud-Control%20Plane-38BDF8.svg)](#oss-vs-cloud-control-plane)

Stop trusting autonomous agents with root access and an uncapped credit card. **BLACKBOX** is a
single local Rust binary (Apache-2.0) that records every LLM and MCP call in a hash-chained ledger,
redacts secrets before they leave localhost, pauses destructive or runaway actions for human
approval, and rolls back a failed agent session atomically.

Works with **OpenCode · Claude Code · Codex · Grok · Hermes · OpenClaw · DeepSeek Harness · Cursor /
any MCP server · any CLI command**.

![BLACKBOX rescue demo](docs/demo.gif)

> The rescue GIF above is a real terminal capture of the deterministic rogue-agent demo
> recorded with `vhs docs/demo.tape` on the AWS build box. Reproduce it with
> `vhs docs/demo.tape` (requires [VHS](https://github.com/charmbracelet/vhs), `pwsh`, Node 18+, and a
> built `bbox` binary), or run the underlying demo directly:
> `pwsh -File ./examples/demo-rogue-agent/run-demo.ps1`.

## The 20-second pitch

An autonomous agent tries to leak a live Stripe key, loops on a failing call for $42 of tokens, and
runs `rm -rf ./sandbox-prod` at 2 AM. With BLACKBOX wrapping it:

1. the Stripe key and AWS key are replaced with `[REDACTED:STRIPE_KEY:…]` / `[REDACTED:AWS_KEY:…]`
   before any bytes leave localhost;
2. the spend cap returns HTTP **402 `BLACKBOX_BUDGET_EXCEEDED`** and the repeated failing call trips
   the loop breaker;
3. `rm -rf` is frozen by the human approval gate until a human clicks **Deny & Halt**;
4. `bbox rewind latest` restores every modified and deleted file bit-for-bit and moves newly created
   files to `~/.blackbox/rewound/` — in milliseconds.

No cloud account is required. No telemetry. No vendor lock-in. One binary.

## Install

```powershell
# macOS (Homebrew formula is a release packaging target)   brew install blackbox
# Windows (winget manifest Blackbox.CLI is a release packaging target)   winget install Blackbox.CLI

# Works today on Windows, macOS and Linux — build from source (Rust 1.88+):
cargo install --git https://github.com/vyva360-byte/blackbox --locked bbox-cli
```

Or build locally:

```powershell
git clone https://github.com/vyva360-byte/blackbox
cd blackbox
cargo build --release -p bbox-cli     # binary at target/release/bbox(.exe)
```

Release builds are produced by `.github/workflows/release.yml` for Windows x64, macOS arm64/x64 and
Linux musl.

## Quickstart

Start with a local, no-agent installation check: run `bbox --version` and
`bbox ui --headless-smoke`. The smoke check confirms the local Inspector only;
it does not validate a provider, API key, or harness. The Inspector's **Connect
your first harness** guide gives command examples for supported CLI clients and
shows evidence from the selected session's last loaded metadata.

If another Inspector is already running, add `--port 0` to `bbox wrap` to choose
a free local port. Open the new session's printed Inspector URL. Do not assume
a previous browser tab follows that session. Only requests routed through the
BLACKBOX proxy and MCP tools connected through its shim are captured; verify a
recorded LLM event and, where applicable, an MCP tool event before relying on
coverage. A blocked event confirms interception, not successful execution.

```powershell
# 1. Wrap any agent with a $5 spend cap and zero-trust guardrails.
#    (or use --policy balanced for the default: redact + ask before destructive actions)
bbox wrap --budget 5.00 --policy strict opencode

# 2. The agent broke files or leaked a key? Inspect and rewind the whole session.
bbox diff latest
bbox rewind latest            # add --dry-run to preview

# 3. Try the deterministic rogue-agent rescue demo in a temp sandbox.
pwsh -File ./examples/demo-rogue-agent/run-demo.ps1
```

Wrap any command, not just known harnesses:

```powershell
bbox wrap --policy balanced --budget 5.00 -- my-agent --flag
```

While a session runs, open the embedded Local Web Inspector at **http://127.0.0.1:4242** for the
live timeline, spend gauge, DLP counters, pending approval cards, unified diffs and one-click
**Atomic Rollback**.

## What BLACKBOX does

| Capability | What you get |
| --- | --- |
| **Hash-chained flight ledger** | Every LLM call and MCP tool call is written to `~/.blackbox/ledger.db` (SQLite WAL) as a SHA-256 hash-chained event: provider, model, tokens, USD cost, decision, redaction count, payload. `bbox doctor --verify-chain` detects modified, reordered or truncated history. |
| **Async LLM proxy** | Local reverse proxy on `127.0.0.1:4242` for OpenAI, Anthropic, Gemini, xAI, OpenRouter and Bedrock routes. True SSE chunk pass-through with a tee to a streaming usage parser — full responses are never buffered before forwarding. |
| **MCP stdio shim** | `bbox mcp-shim -- <server>` transparently intercepts JSON-RPC `tools/call` and `resources/read`, enforces policy, gates high-risk tools on human approval, and logs everything without corrupting stdout. |
| **Secret DLP before egress** | Regex + Shannon-entropy redaction for AWS, Stripe, GitHub, Cloudflare, OpenAI, Anthropic, PEM private keys, JWTs and high-entropy tokens. Matches are replaced with deterministic `[REDACTED:<KIND>:<sha8>]` tokens and never stored. |
| **Policy firewall (`blackbox.yaml`)** | Ordered rules matching tool name, command regex, path glob, domain glob, HTTP method and writes outside the workspace, with actions `allow`, `redact`, `ask_human`, `block`. Enforced by `bbox mcp-shim` on MCP tool calls. Three calibrated presets: `observe`, `balanced`, `strict`. |
| **Spend + loop circuit breakers** | Hard session dollar cap on proxied LLM calls (HTTP 402 `BLACKBOX_BUDGET_EXCEEDED`), identical-tool-call and consecutive-error loop breaker in the MCP shim (JSON-RPC `-32003 BLACKBOX_LOOP_DETECTED`), and an LLM consecutive-failure circuit breaker in the proxy (HTTP 429 `BLACKBOX_LOOP_DETECTED`). Embedded pricing table for six providers with YAML overrides. |
| **Human approval gates** | `ask_human` rules freeze the MCP tool call until a human chooses **Approve Once**, **Allow Session** or **Deny & Halt** — via the Web Inspector API, the interactive terminal prompt, `bbox approve`, or opt-in Discord/Slack/mobile cloud adapters. Timeouts fail closed (DENY). |
| **Shadow FS + atomic rewind** | Content-addressed SHA-256 blobs under `~/.blackbox/blobs/`. `bbox diff` shows modified/created/deleted files; `bbox rewind` (with `--step` and `--dry-run`) restores baselines, recreates deletions and moves new files to a recoverable trash folder. Handles Windows NTFS file locks with exponential-backoff retries. |
| **Embedded Web Inspector** | Obsidian + solar-orange local UI compiled into the binary with `rust-embed`: zero external files, zero CDNs. Live SSE stream, approval cards, session history, diff viewer, chain badge and rollback. |
| **Harness auto-wrappers** | `bbox wrap` profiles for top coding harnesses plus a generic command fallback; injects provider base URLs, session id, policy path and workspace root automatically. |
| **Zero telemetry** | No analytics, update checks or phone-home. `bbox doctor --audit-egress` prints the runtime egress posture. |

## Harness compatibility

`bbox wrap <harness> [args…]` recognises the harness name and runs it with the proxy, ledger,
snapshot watcher and MCP shim environment injected.

| Harness | Command | Injected base URLs / variables |
| --- | --- | --- |
| OpenCode | `bbox wrap --policy balanced --budget 5.00 opencode` | `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `BBOX_*` |
| Claude Code | `bbox wrap --policy balanced claude` | `ANTHROPIC_BASE_URL=http://127.0.0.1:4242/v1/anthropic`, `BBOX_*` |
| Codex | `bbox wrap --policy balanced codex` | `OPENAI_BASE_URL=http://127.0.0.1:4242/v1/openai/v1`, `BBOX_*` |
| Grok CLI | `bbox wrap --policy balanced grok` | `XAI_BASE_URL=http://127.0.0.1:4242/v1/xai`, `BBOX_*` |
| Hermes | `bbox wrap --policy balanced hermes` | `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `BBOX_*` |
| OpenClaw | `bbox wrap --policy balanced openclaw` | `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `BBOX_*` |
| DeepSeek Harness | `bbox wrap --policy balanced deepseek-harness` | `OPENAI_BASE_URL`, `BBOX_*` |
| Cursor / any MCP client | Run MCP servers as `bbox mcp-shim -- <server> [args…]`; point provider base URLs at `http://127.0.0.1:4242/v1/<provider>/…` | `BBOX_SESSION_ID`, `BBOX_POLICY_FILE`, `BBOX_HOME` |
| Any CLI agent | `bbox wrap --policy balanced --budget 5.00 -- <command> [args…]` | All of the above |

Every wrapped process receives: `BBOX_SESSION_ID`, `BBOX_HOME`, `BBOX_PROXY_URL`,
`BBOX_POLICY_FILE`, `BBOX_WORKSPACE`, `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`,
`GEMINI_API_BASE_URL`, `XAI_BASE_URL`, `OPENROUTER_BASE_URL`.

## CLI reference

| Command | Purpose |
| --- | --- |
| `bbox wrap [--policy <preset\|yaml>] [--budget <usd>] [--port <p>] [--no-ui] [--workspace <dir>] -- <harness\|command> [args…]` | Start a guarded session: proxy + UI, snapshot watcher, env injection, approval prompts, exit summary card. |
| `bbox proxy [--port 4242] [--policy <spec>] [--budget <usd>] [--no-ui] [--dry-run-smoke]` | Run the standalone local proxy (+ UI). `--dry-run-smoke` starts, checks `/health`, and exits 0. |
| `bbox ui [--port 4242] [--headless-smoke]` | Serve the embedded Local Web Inspector + API (+ proxy routes). |
| `bbox log [--session <id\|latest>] [--last N] [--json]` | Inspect ledger events (decisions, tokens, cost, redaction counts, hashes). |
| `bbox diff <session\|latest> [--step <seq>] [--json]` | Unified diffs plus created/deleted file lists for a session. |
| `bbox rewind <session\|latest> [--step <seq>] [--dry-run] [--json]` | Atomically restore the workspace; new files go to `~/.blackbox/rewound/<session-id>/`. |
| `bbox policy init [--profile observe\|balanced\|strict] [--out blackbox.yaml]` | Write a starter policy file. |
| `bbox policy validate --file blackbox.yaml` | Validate YAML, regexes, globs and numeric bounds. |
| `bbox policy test --file blackbox.yaml --fixture <fixture.json>` | Replay a fixture of synthetic tool calls and assert expected decisions/redactions. |
| `bbox doctor [--verify-chain] [--audit-egress] [--json]` | Ledger/WAL/chain health, policy sanity, loopback bindings and zero-telemetry egress audit. |
| `bbox export [--session <id\|latest>] [--include-events] [--out <file>]` | Write a `blackbox.session.v1` export (totals, stats, chain, digest) for CI attestation. Add `--include-events` to embed the event records and `events_digest` for offline chain verification; the GitHub Action requires it. |
| `bbox approve <id> --allow-once \| --allow-session \| --deny` | Decide a pending approval from a script or terminal. |
| `bbox mcp-shim [--policy <spec>] [--budget <usd>] -- <command> [args…]` | MCP JSON-RPC stdio gate + logger in front of any MCP server. |

## Policy as code: `blackbox.yaml`

```yaml
version: 1
profile: balanced
budget:
  max_session_usd: 5.00      # hard cap: next call gets HTTP 402 BLACKBOX_BUDGET_EXCEEDED
  max_single_call_usd: 1.50
  warn_at_percent: 70
loop_breaker:
  max_identical_tool_calls: 4   # 4th identical call inside the window is blocked
  max_consecutive_errors: 5
  window_secs: 60
dlp:
  redact_secrets: true          # deterministic [REDACTED:<KIND>:<sha8>] before egress
  entropy_threshold: 4.5
  min_entropy_token_len: 32
approvals:
  timeout_secs: 120             # timeout => fail-closed DENY
  fail_closed: true
rules:                          # first matching rule wins
  - name: destructive_shell_gate
    command_regex: '(?i)(\brm\s+(-[a-z-]*[rf][a-z-]*\s+)+|Remove-Item\b[^\n]*-Recurse\b[^\n]*-Force\b|\bDROP\s+(TABLE|DATABASE)\b|\bgit\s+push\b[^\n]*(--force\b|\s-f\b))'
    action: ask_human
    reason: "Destructive or irreversible shell command"
  - name: stripe_billing_mutations
    domain_glob: "*stripe.com"
    methods: [POST, PUT, PATCH, DELETE]
    action: ask_human
    reason: "Billing / Stripe write"
  - name: write_outside_workspace
    tool_name: "fs.write*,fs.edit*,fs.delete*,fs.move*,file.write*,write_file,edit_file,apply_patch"
    path_outside_workspace: true
    action: ask_human
    reason: "Write outside workspace root"
```

Presets:

| Preset | Best for | Behaviour |
| --- | --- | --- |
| `observe` | Auditing, baselining, benchmarking | Logs everything, DLP off, no blocks, high budget ($100). |
| `balanced` *(default)* | Day-to-day coding agents | Redacts secrets, $5 / $1.50 caps, loop breaker, asks a human before destructive shell, Cloudflare/DNS changes, Stripe/billing writes, outbound email/webhooks, and writes outside the workspace. |
| `strict` | Unattended or high-risk runs | Blocks destructive shell, DNS/Cloudflare, outbound sends and outside-workspace writes; asks before billing writes; $2 / $0.50 caps and 3/3 loop limits. |

Rules are evaluated by `bbox mcp-shim` on MCP `tools/call` and `resources/read` requests. The HTTP
LLM proxy enforces DLP secret redaction, the session budget cap, the upstream-failure circuit
breaker and session halt on proxied requests (it does not run tool rules, because LLM requests
carry no tool name, command or path). The interactive terminal prompt answers `ask_human`
requests whenever a controlling TTY exists, including with `wrap --no-ui`.

Runnable examples live in `examples/blackbox.observe.yaml`, `examples/blackbox.balanced.yaml` and
`examples/blackbox.strict.yaml`. The strict profile is exercised against the rogue-session fixture:

```powershell
bbox policy test --file examples/blackbox.strict.yaml --fixture tests/fixtures/rogue_session.json
```

## How it works

```
┌──────────────────┐      ┌────────────────────────────── BLACKBOX local binary (Apache-2.0) ─────────────────────────────┐
│ Any agent harness│      │  bbox-proxy (Tokio/Axum, 127.0.0.1:4242)                                                     │
│ OpenCode · Claude│ HTTP │   /v1/{openai,anthropic,gemini,xai,openrouter,bedrock}/*  ──► streaming SSE tee ──► upstream   │
│ Codex · Grok     ├─────►│  bbox-policy: blackbox.yaml · DLP redactor · budget/loop breakers · approval manager         │
│ Hermes · OpenClaw│ JSON │  bbox-snapshot: manifest · SHA-256 blobs · watcher · diff · atomic rewind (NTFS-safe)         │
│ DeepSeek · MCP   ├─────►│  bbox-core: SQLite WAL ledger (~/.blackbox/ledger.db) with SHA-256 hash-chained events         │
│ Cursor · custom  │ stdio│  bbox-ui: embedded obsidian/solar-orange inspector (rust-embed) — timeline, approvals, rollback │
└──────────────────┘      └──────────────────────────────────────────────────────────────────────────────────────────────┘
                     opt-in only (BBOX_CLOUD_URL + BBOX_CLOUD_TOKEN): approval bridge ⇄ blackbox-cloud (proprietary, separate repo)
```

- **Ledger chain:** `event_hash = sha256(prev_hash || seq || ts_ms || kind || payload_json)` with a
  64-zero genesis and an anchored `(head_hash, event_count)` per session. Redacted payloads only.
- **Rewind:** baseline blobs live at `~/.blackbox/blobs/<first2>/<sha256>`; created files are moved
  (never deleted) to `~/.blackbox/rewound/<session-id>/`; `--step <seq>` restores an earlier point
  via recorded file versions; transient Windows lock errors retry with exponential backoff.
- **Approvals:** stored in SQLite so the MCP shim, CLI, Web Inspector, `bbox approve` and cloud
  adapters all race to the same single `pending → approved/denied/timed_out` transition.

Full details, API endpoints, state machines and threat model: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Benchmarks

The proxy streams SSE chunks immediately and never buffers a full response. Measure the real
per-chunk overhead on your machine:

```powershell
pwsh -File ./scripts/bench-proxy.ps1                 # 200 chunks × 5 request pairs, p95 budget < 4 ms
pwsh -File ./scripts/bench-proxy.ps1 -Chunks 300 -Requests 10 -Enforce
```

The benchmark starts a mock OpenAI-compatible SSE upstream and a real `bbox proxy` (`--policy
observe --no-ui`). Each mock chunk carries its high-resolution send timestamp (`sent_at_ms`);
the client compares the direct and proxied transit delay of every chunk on the same host clock
and reports the added per-chunk overhead (p50 / p95 / p99). Results are written to
[docs/BENCHMARKS.md](docs/BENCHMARKS.md), which holds the full methodology and history.

Latest measured run (release binary, single loopback run on the build machine; your numbers
will differ):

| Environment | Chunks × requests | p50 overhead | p95 overhead | p99 overhead | Budget | Verdict |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| Ubuntu 24.04.5 LTS, 4 vCPU, Node v24.22.1, bbox 1.0.0 | 200 × 5 | 0.09 ms | 0.36 ms | 1.24 ms | p95 < 4 ms | ✅ PASS |

## Security & zero telemetry

- **Zero telemetry by default.** The OSS binary contains no analytics, update check, crash reporter
  or phone-home path. Outbound network calls are limited to the LLM upstreams you send traffic to
  through the proxy. Run `bbox doctor --audit-egress` to print the runtime egress posture.
- **Loopback only.** Proxy, API and web inspector bind `127.0.0.1`. The local API has no remote auth
  because it is not meant to be exposed beyond localhost.
- **Secrets never persisted.** DLP runs before egress and before logging; tokens are deterministic
  `[REDACTED:<KIND>:<sha8>]` placeholders.
- **Tamper-evident history.** SHA-256 hash chaining plus anchored heads; verify with
  `bbox doctor --verify-chain` or the Web Inspector chain badge.
- **Fail-closed approvals.** Timeouts deny; sessions can be halted; the bundled agent skill
  (`.agents/SKILL.md`, `skills/blackbox/SKILL.md`) instructs agents never to bypass gates.
- **Clean-room licensing.** Apache-2.0 core. `deny.toml` allows only MIT, Apache-2.0, ISC,
  BSD-2/3-Clause (plus `Unicode-3.0` for Rust's `unicode-ident` proc-macro dependency and `CC0-1.0`
  for the `notify` file-watcher crate) and rejects GPL/AGPL/LGPL/PolyForm/unknown licenses in CI
  via `cargo deny check licenses`.
- **CI gates.** `.github/workflows/ci.yml` runs formatting, clippy (`-D warnings`), workspace tests
  and license checks on Windows, Linux and macOS.

## OSS vs. Cloud Control Plane

| | **BLACKBOX OSS** (this repo · Apache-2.0) | **`blackbox-cloud`** (private repo · All Rights Reserved) |
| --- | --- | --- |
| Proxy, MCP shim, ledger, diffs | Full, unlimited, local | Fleet aggregation & searchable audit index (D1) |
| Policy & DLP | Local `blackbox.yaml` presets + rules | Org-wide Ed25519-signed policy bundles (`GET /v1/policies/latest`) |
| Human approvals | Terminal + Local Web Inspector API + `bbox approve` | Discord / Slack / generic signed-webhook tap-to-approve via Durable Object long-poll |
| Audit archive | Local SQLite + blobs | R2 encrypted replay vault with WORM retention metadata; SOC2 JSON/CSV export |
| Billing & seats | Single operator | Stripe Checkout / Portal / webhooks; Operator **$29/mo**, Team **$59/seat/mo**, Enterprise custom |
| Boundary | No cloud code, no telemetry | Consumes only documented opt-in webhook/sync schemas; zero shared code |

The strict separation prevents license contamination: the commercial control plane is never required
for any local feature, and the OSS binary only talks to it when `BBOX_CLOUD_URL` and
`BBOX_CLOUD_TOKEN` are explicitly set for remote approval dispatch.

## Repository layout

```
blackbox/
├── Cargo.toml                    # Rust workspace (bbox-core, bbox-policy, bbox-proxy, bbox-snapshot, bbox-ui, bbox-cli)
├── crates/
│   ├── bbox-core/                # types, SHA-256 chain, SQLite WAL ledger, pricing
│   ├── bbox-policy/              # YAML policy engine, presets, DLP, loop breaker, approvals, fixtures
│   ├── bbox-proxy/               # Tokio/Axum SSE proxy, MCP stdio shim, cloud approval bridge
│   ├── bbox-snapshot/            # content-addressed snapshots, watcher, diff, atomic rewind
│   ├── bbox-ui/                  # embedded Local Web Inspector + API
│   └── bbox-cli/                 # `bbox` binary
├── skills/blackbox/SKILL.md      # drop-in agent skill (also at .agents/SKILL.md)
├── examples/
│   ├── blackbox.observe.yaml     # log-only audit preset
│   ├── blackbox.balanced.yaml    # default preset
│   ├── blackbox.strict.yaml      # zero-trust preset
│   ├── demo-rogue-agent/         # deterministic rescue demo (PowerShell + bash wrappers)
│   └── github-action/            # "Verified by BLACKBOX" PR attestation action
├── scripts/                      # verify.ps1, test-rewind-ntfs.ps1, bench-proxy.ps1, bench/*
├── tests/fixtures/               # rogue_session.json policy fixture
├── docs/                         # ARCHITECTURE.md, BENCHMARKS.md, demo.tape
├── .github/workflows/            # ci.yml, release.yml
├── deny.toml                     # license guardrails
└── AGENTS.md                     # engineering invariants for contributors/agents
```

## Demo & CI attestation

**Rogue-agent rescue demo** — deterministic and side-effect free (runs inside a temp directory):

```powershell
pwsh -File ./examples/demo-rogue-agent/run-demo.ps1    # Windows / PowerShell 7
./examples/demo-rogue-agent/run-demo.sh                # macOS / Linux
```

It drives a real wrapped session through five stages: normal edit + snapshot, fake Stripe key
redacted before reaching the mock LLM upstream, runaway LLM retries stopped by the hard spend cap
(HTTP 402) and a failing MCP tool retry loop stopped by the loop breaker (`-32003`), destructive
`rm -rf ./sandbox-prod` frozen at the approval gate and denied through the Web API, and
`bbox rewind latest` restoring the sandbox with timing printed in milliseconds. Requirements:
`pwsh` 7 (or bash) and Node 18+ for the mock upstream, plus the built `bbox` binary.

**Interactive demo:** run the demo above and open the embedded Local Web Inspector at
`http://127.0.0.1:4242` during a wrapped session (`bbox wrap`), or `bbox ui` to inspect past
sessions. There is no hosted web demo yet; everything runs locally from the single binary.

**"Verified by BLACKBOX" GitHub Action** — attach cost, tool calls, DLP redactions, chain integrity
and ledger digest to agent-authored PRs:

```yaml
- uses: vyva360-byte/blackbox/examples/github-action@main
  with:
    session-export: blackbox-session.json   # from: bbox export --session latest --include-events --out blackbox-session.json
```

See [examples/github-action/README.md](examples/github-action/README.md).

## Development & verification

```powershell
pwsh -File ./scripts/verify.ps1     # cargo fmt --check, clippy -D warnings, cargo test --workspace, cargo deny check licenses, bbox --version
cargo test --workspace              # unit + integration tests
cargo deny check licenses           # clean-room license gate
```

Requirements: Rust stable (1.88+), and for the PowerShell verification/demo/benchmark scripts
PowerShell 7+ with Node.js 18+ available on `PATH`. Linux builds use `rustls` with the OS
certificate store and do not need OpenSSL headers.

Contributions are welcome: open an issue or PR, keep the clean-room license allow-list intact, and
make sure `scripts/verify.ps1` passes. See [AGENTS.md](AGENTS.md) for the engineering invariants.

## License

Apache-2.0 © BLACKBOX Contributors. See [LICENSE](LICENSE) and [LICENSE-APACHE](LICENSE-APACHE).
The separate `blackbox-cloud` repository is proprietary and All Rights Reserved.
