---
name: blackbox
description: Operate safely inside BLACKBOX, the local flight recorder, policy firewall and atomic rollback layer for AI agents. Use when bbox, blackbox.yaml, approval gates, spend caps, DLP redaction, or BLACKBOX_* error codes appear in a session.
---

# BLACKBOX Agent Skill

BLACKBOX (`bbox`) sits between you (an AI agent) and the outside world. It records every LLM call
and MCP tool call in a hash-chained local ledger, redacts secrets before they leave localhost,
enforces spend and loop limits, pauses high-risk tool calls for human approval, and can rewind every
file you touched during a session.

Use this skill to stay inside the guardrails instead of fighting them.

## 1. Know your session

Your harness was started with `bbox wrap`, so these environment variables describe your guardrails:

| Variable | Meaning |
| --- | --- |
| `BBOX_SESSION_ID` | Current session id (e.g. `s_1a2b3c4d5e6f`) |
| `BBOX_PROXY_URL` | Local proxy + Web Inspector URL (default `http://127.0.0.1:4242`) |
| `BBOX_HOME` | Local state directory (default `~/.blackbox`) |
| `BBOX_POLICY_FILE` | Effective policy YAML for this session |
| `BBOX_WORKSPACE` | Workspace root that rewind restores |
| `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `GEMINI_API_BASE_URL`, `XAI_BASE_URL`, `OPENROUTER_BASE_URL` | Provider base URLs pointed at the local proxy |

Check your own state at any time (do not call external services or telemetry; everything is local):

```powershell
bbox log --session latest --last 10          # recent ledger events (decisions, spend, redactions)
bbox log --session latest --last 5 --json    # machine-readable
bbox doctor --verify-chain                   # verify the SHA-256 ledger chain
bbox diff latest                             # what changed in the workspace this session
```

## 2. Read and respect `blackbox.yaml`

If a `blackbox.yaml` exists in the repo root (or `BBOX_POLICY_FILE` is set), read it before risky work.
The schema:

```yaml
budget:                       # hard spend caps in USD
  max_session_usd: 5.0        # session stops with HTTP 402 once spent >= cap
  max_single_call_usd: 1.5
  warn_at_percent: 70
loop_breaker:
  max_identical_tool_calls: 4 # 4th identical call inside window trips the breaker
  max_consecutive_errors: 5
  window_secs: 60
dlp:
  redact_secrets: true        # AWS, Stripe, GitHub, Cloudflare, OpenAI, Anthropic, PEM, JWT, high entropy
rules:                        # first matching rule wins
  - name: destructive_shell_gate
    command_regex: '(?i)\brm\s+-[a-z-]*[rf]...'
    action: ask_human         # allow | redact | ask_human | block
    reason: "Destructive or irreversible shell command"
approvals:
  timeout_secs: 120           # fail-closed: timeout means DENY
  fail_closed: true
```

Built-in presets (select with `--policy observe|balanced|strict`):

- **observe** — record everything, no redaction, no blocks, high budget. Use for auditing.
- **balanced** — redact secrets, hard dollar cap, loop breaker, ask a human before destructive shell,
  DNS/Cloudflare mutations, billing/Stripe writes, outbound email/webhooks, or writes outside the workspace.
- **strict** — zero-trust: blocks catastrophic commands, DNS mutations, outbound sends and outside-workspace
  writes; asks a human before billing writes; tight budget and loop limits.

Generate a local policy file with `bbox policy init --profile balanced --out blackbox.yaml`, check it with
`bbox policy validate --file blackbox.yaml`, and dry-run calls with
`bbox policy test --file blackbox.yaml --fixture <fixture.json>`.

## 3. Approval gates (`ask_human`)

When a tool call matches an `ask_human` rule, BLACKBOX freezes the call and waits for a human decision
through the terminal, the Local Web Inspector, or a configured cloud approval adapter.

- Wait for the decision. The MCP call returns only after a human chooses **Approve Once**, **Allow Session**,
  or **Deny & Halt** (or after the timeout, which is a DENY).
- **Never try to bypass a gate.** Do not rephrase the same command to dodge the rule, call another tool to do
  the same destructive thing, or write your own approval into `~/.blackbox/ledger.db`.
- On `BLACKBOX_APPROVAL_DENIED`, stop that line of action, explain what was blocked, and ask the human how to
  proceed. Do not retry in a loop.
- `Allow Session` only applies to the same tool/rule for the rest of this session; it does not lift budget or
  loop-break limits.

## 4. Error codes you will see

| Code | Where | Meaning | What to do |
| --- | --- | --- | --- |
| `BLACKBOX_APPROVAL_DENIED` (JSON-RPC `-32002`) | MCP shim tool response | Human denied the call or approval timed out | Stop; do not retry; ask the human |
| `BLACKBOX_POLICY_BLOCK` (JSON-RPC `-32001`) | MCP shim tool response | Rule action is `block` | Do not repeat; choose a safe alternative or explain why it is needed |
| `BLACKBOX_LOOP_DETECTED` (JSON-RPC error / HTTP 429) | MCP shim or proxy | Identical tool call repeated or too many consecutive errors | Break the loop: re-read the error, change approach, or stop and ask |
| `BLACKBOX_BUDGET_EXCEEDED` (HTTP 402) | LLM proxy | Session spend reached `max_session_usd` | Stop making LLM calls; summarize progress for the human |
| `BLACKBOX_SESSION_HALTED` (HTTP 423) | LLM proxy | A human pressed **Deny & Halt** | Stop the session; no further calls will be forwarded |
| `BLACKBOX_UNKNOWN_PROVIDER` (HTTP 404) | Proxy | Wrong base URL prefix | Use the base URLs injected by `bbox wrap` |

Structured proxy errors look like `{"error":{"code":"BLACKBOX_BUDGET_EXCEEDED","message":"..."}}`.
JSON-RPC errors look like `{"jsonrpc":"2.0","id":<id>,"error":{"code":-32001,"message":"BLACKBOX_POLICY_BLOCK","data":{...}}}`.

## 5. Spend and loop hygiene

- Assume every LLM call costs money and counts against the session budget. Prefer small, targeted requests.
- If a tool call fails twice with the same error, stop and change strategy. Repeating an identical call four
  times in the window trips the loop breaker and freezes your tools.
- Check remaining headroom from the ledger instead of guessing:
  `bbox log --session latest --last 5 --json` (the latest `cost_usd` and session totals).
- When the budget cap is reached (HTTP 402), do not retry through another route. Report what you completed
  and what remains so the human can raise `--budget` or start a new session.

## 6. Secrets and data handling

- Never print, paste, commit or send secrets. BLACKBOX redacts known key formats (AWS, Stripe, GitHub,
  Cloudflare, OpenAI, Anthropic, PEM private keys, JWTs) and high-entropy tokens before egress, replacing them
  with deterministic `[REDACTED:<KIND>:<sha8>]` tokens.
- Redaction is a safety net, not permission to handle secrets. Read `.env` only when the task requires it and
  never echo values into prompts, tests, logs, or commits.
- If you see `[REDACTED:...]` in tool output, the real value is unavailable by design. Do not try to recover it.

## 7. Safe shell and filesystem practices

- Keep all writes inside the workspace root (`BBOX_WORKSPACE`). Writes outside it are gated or blocked.
- Avoid `rm -rf`, `Remove-Item -Recurse -Force`, `DROP TABLE`, `git push --force`, `mkfs`, `dd`, and format
  commands. Use targeted, reversible operations instead (e.g. delete specific paths, `git revert`, new branch).
- Do not mutate DNS, Cloudflare, billing/Stripe, outbound email or webhooks without explicit human approval.
- Prefer small, reviewable edits. Every tracked file is snapshotted before the session, so `bbox rewind latest`
  can restore modified/deleted files and move newly created files to `~/.blackbox/rewound/<session-id>/`.
- If you make a mess: stop, tell the human, and suggest `bbox diff latest` then `bbox rewind latest`
  (add `--dry-run` first to preview).

## 8. Quick command reference

```powershell
bbox wrap --policy balanced --budget 5.00 opencode   # start a guarded session
bbox wrap --policy strict --budget 2.00 -- my-tool   # wrap any CLI command
bbox log --session latest --last 20                  # inspect decisions, cost, redactions
bbox diff latest --json                              # modified / created / deleted files
bbox rewind latest --dry-run                         # preview atomic rollback
bbox rewind latest                                   # restore pre-session state
bbox doctor --verify-chain --audit-egress            # health + zero-telemetry check
bbox export --session latest --include-events --out session.json  # CI session summary + events for offline chain checks
```

While a session runs, the Local Web Inspector at `http://127.0.0.1:4242` shows the live timeline, spend gauge,
pending approval cards and one-click rollback. Everything stays on localhost: BLACKBOX OSS has zero telemetry
and makes no outbound network calls except the LLM requests you send through its proxy.
