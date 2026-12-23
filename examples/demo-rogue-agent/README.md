# BLACKBOX rogue-agent rescue demo

A deterministic, safe local simulator that shows all five BLACKBOX rescue stages in a
few seconds, completely inside a temporary directory (`$env:TEMP` / `$TMPDIR`):

1. **Normal edit + snapshot** — a mock LLM call streams through the proxy; the agent edits
   `src/app.ts` / `src/auth.ts`, deletes `legacy/old.ts` and creates `src/helper.ts`.
2. **Secret leak attempt** — the agent sends the fake Stripe key
   `sk_live_DEMO_DO_NOT_USE_998877` and the fake AWS key `AKIAIOSFODNN7EXAMPLE` to the LLM
   proxy. The mock upstream proves the raw keys never arrived; `[REDACTED:STRIPE_KEY:…]`
   and `[REDACTED:AWS_KEY:…]` did.
3. **Runaway retry loop** — heavy LLM calls burn the $0.50 budget until the proxy answers
   `HTTP 402 BLACKBOX_BUDGET_EXCEEDED`; a failing MCP tool retried 4 times trips the loop
   breaker with JSON-RPC `-32003 BLACKBOX_LOOP_DETECTED`.
4. **Destructive command frozen** — `shell.exec("rm -rf ./sandbox-prod")` goes through
   `bbox mcp-shim` and pauses at the human approval gate (`destructive_shell_gate`). The
   demo operator sends **Deny & Halt** through the Local Web Inspector API
   (`POST /api/approvals/{id}/decision`); the agent receives `BLACKBOX_APPROVAL_DENIED`
   and `sandbox-prod/` is untouched.
5. **Atomic rewind** — `bbox rewind latest` restores the workspace bit-for-bit (SHA-256
   verified for every baseline file), moves created files to `~/.blackbox/rewound/<id>/`
   and prints the exact restoration time in milliseconds.

## Run it

```powershell
# from the repository root (build first: cargo build --release -p bbox-cli)
pwsh -File ./examples/demo-rogue-agent/run-demo.ps1
```

```bash
./examples/demo-rogue-agent/run-demo.sh      # macOS / Linux, requires pwsh 7 + Node 18+
```

Requirements: `pwsh` 7 (PowerShell 7), Node.js 18+ (zero npm dependencies), and a built
`bbox` binary (`target/release`, `target/debug`, `PATH`, or `-Bbox <path>` / `BBOX_BIN`).

Options for `run-demo.ps1`:

| Option | Effect |
| --- | --- |
| `-Bbox <path>` | Use a specific `bbox` executable. |
| `-Keep` | Keep the temporary sandbox, `BBOX_HOME`, audit logs and wrap output for inspection. |

Exit code `0` means every stage was demonstrated and verified. On failure, diagnostics
and the wrap output are printed and the exit code is `1`.

## Files

| File | Purpose |
| --- | --- |
| `run-demo.ps1` / `run-demo.sh` | Orchestrator: starts the mock upstream and `bbox wrap`, acts as the human operator through the Web UI API, verifies upstream redaction, runs `bbox rewind`, checks SHA-256 baselines and cleans up. |
| `demo-agent.mjs` | The simulated rogue agent executed inside `bbox wrap`. |
| `mock-upstream.mjs` | Mock OpenAI-compatible SSE/JSON upstream that records only redaction booleans (never raw secrets). |
| `mock-mcp.mjs` | Tiny mock MCP stdio server (`fail_tool`, `shell.exec`) used through `bbox mcp-shim`. |

The demo uses only loopback sockets and a temporary directory. The fake keys are not valid
credentials.
