# BLACKBOX (`bbox`) — Repository System Spec & Engineering Rules

You are building BLACKBOX (`bbox`), an open-source (Apache-2.0) local-first Agent Flight Recorder,
Policy Firewall, and Atomic Rollback Engine written in Rust.

## Non-negotiable architecture & engineering constraints

1. **Clean-room licensing.** Every crate dependency MUST be MIT, Apache-2.0, ISC, or BSD-2/3-Clause
   (plus the `Unicode-3.0` exception for Rust's `unicode-ident` proc-macro dependency and the
   `CC0-1.0` exception for the `notify` file-watcher crate, both documented in `deny.toml`).
   Never copy code or patterns from AGPL, GPL, or PolyForm Noncommercial repos. Enforce with
   `cargo deny check licenses`.
2. **Zero telemetry by default.** The OSS binary makes ZERO outbound network calls except
   explicitly proxied agent traffic (and opt-in cloud approval traffic only when `BBOX_CLOUD_URL`
   and `BBOX_CLOUD_TOKEN` are set). No analytics, no update checks, no crash reporting.
3. **Windows PowerShell 7 first + cross-platform.** All developer scripts, CLI examples, and
   verification checks must work cleanly in Windows PowerShell 7 (`pwsh.exe`) as well as Linux and
   macOS. Handle NTFS file locks and Windows path separators (`std::path::PathBuf`) deterministically.
4. **Single static-style binary.** Local UI assets are embedded via `rust-embed`. Local persistence
   uses embedded SQLite (`rusqlite` with `bundled` feature + WAL mode) and content-addressed SHA-256
   blobs. No Docker, Redis, or Postgres is required for OSS.
5. **Performance budget.** Streaming SSE proxy pass-through must forward chunks immediately and
   must never buffer a full LLM response before forwarding.
6. **Test-driven gates.** Every phase ships unit tests, integration tests, and a runnable
   PowerShell 7 verification command.

## Workspace layout

```
blackbox/
├── Cargo.toml                  # Rust workspace root
├── LICENSE / LICENSE-APACHE    # Apache-2.0
├── deny.toml                   # cargo-deny license policy
├── crates/
│   ├── bbox-core/              # Domain types, SHA-256 hash chain, SQLite WAL ledger, pricing
│   ├── bbox-policy/            # YAML policy engine, presets, DLP redactor, loop breaker, approvals
│   ├── bbox-proxy/             # Tokio/Axum LLM SSE proxy, MCP stdio shim, cloud approval bridge
│   ├── bbox-snapshot/          # Content-addressed FS snapshots, diff, atomic rewind
│   ├── bbox-ui/                # Embedded obsidian/solar-orange web inspector (rust-embed)
│   └── bbox-cli/               # Single binary entrypoint (`bbox`)
├── skills/blackbox/SKILL.md    # Drop-in agent skill
├── .agents/SKILL.md            # Drop-in `.agents/` copy
├── examples/                   # Policy YAML templates, GitHub Action, demo rogue agent
├── scripts/                    # verify.ps1, test-rewind-ntfs.ps1, bench-proxy.ps1
├── tests/fixtures/             # rogue_session.json policy fixture
└── docs/                       # demo.tape, BENCHMARKS.md, architecture notes
```

The proprietary commercial control plane lives in a separate private repository
(`blackbox-cloud`, All Rights Reserved) with zero shared code and zero license contamination.

## Crate dependency graph (strictly acyclic)

```
bbox-core  <-  bbox-policy  <-  bbox-proxy  <-  bbox-ui
    ^              ^                 ^              ^
    +--------- bbox-snapshot         +---------- bbox-cli (depends on all)
```

`bbox-core` must not depend on any other workspace crate. `bbox-policy` and `bbox-snapshot` depend
only on `bbox-core`. `bbox-proxy` depends on `bbox-core` + `bbox-policy`. `bbox-ui` depends on
`bbox-core`, `bbox-policy`, `bbox-proxy`, `bbox-snapshot`. `bbox-cli` depends on all crates.

## Core data invariants

- `~/.blackbox/ledger.db` (override root with `BBOX_HOME`) is SQLite in WAL mode.
- Event hash chain: `event_hash = sha256(prev_hash || seq || ts_ms || kind || payload_json)` using
  direct string concatenation, with genesis `prev_hash` = 64 zero characters. `seq` is a global
  monotonically increasing integer. `chain_heads` anchors the last hash and event count so that
  truncated tails are detected.
- Never persist raw secrets. DLP-redacted payloads only.
- Secrets are redacted deterministically as `[REDACTED:<KIND>:<first 8 hex of sha256(secret)>]`.
- Content-addressed blobs live at `~/.blackbox/blobs/<first2>/<sha256>`.
- Rewound newly-created files are moved (never deleted) to `~/.blackbox/rewound/<session-id>/`.
- Local-only network surfaces bind `127.0.0.1`.

## Verification

- `pwsh -File ./scripts/verify.ps1` runs format, clippy (`-D warnings`), workspace tests,
  `cargo deny check licenses`, and `bbox --version`.
- CI runs the same gates on `windows-latest`, `ubuntu-latest`, and `macos-latest`.
- On Linux machines without system OpenSSL headers, TLS is provided by `rustls` with
  `rustls-native-certs` (no OpenSSL build dependency).
