# Verified by BLACKBOX — GitHub Action

Attach a concise, verifiable attestation of an AI-agent session to every pull request:
cost in USD, LLM calls, tool calls, DLP secret-redaction count, SHA-256 ledger digest and
hash-chain integrity.

The action reads a session export created locally by the BLACKBOX CLI:

```powershell
bbox export --session latest --include-events --out blackbox-session.json
```

`--include-events` is required: it embeds the ledger event records in the export so the action can
verify the hash chain and `events_digest` offline. An export without events is rejected as
INVALID because the chain cannot be verified.

## Usage

```yaml
name: Agent PR attestation

on:
  pull_request:

jobs:
  blackbox:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4

      # ... run your agent under `bbox wrap` and write blackbox-session.json ...

      - name: Verified by BLACKBOX
        uses: vyva360-byte/blackbox/examples/github-action@main
        with:
          session-export: blackbox-session.json
          # github-token: ${{ secrets.GITHUB_TOKEN }}   # default uses github.token
          # comment: 'true'                             # set 'false' to print only
          # fail-on-invalid-chain: 'true'               # fail if the hash chain is broken
```

The action:

1. Validates that the export uses schema `blackbox.session.v1`.
2. Recomputes the export digest and verifies the embedded events: every event hash, `prev_hash`
   link, event count, chain head and `events_digest`. Exports without events, malformed
   containers or records, and tampered values fail closed: the attestation records
   `chain_valid: false` and `chain_verified: false`.
3. Writes `blackbox-attestation.json` in the working directory and appends the badge to
   `$GITHUB_STEP_SUMMARY`.
4. Creates a PR comment tagged with `<!-- BLACKBOX-ATTESTATION -->`, or updates the existing
   one on later runs.
5. Fails the step when `chain.valid` is `false` (unless `fail-on-invalid-chain: 'false'`, which
   still writes an INVALID attestation with `chain_valid: false`).

Example comment:

```markdown
## 🟠 Verified by BLACKBOX

| Attestation | Value |
| --- | --- |
| Session | `s_1a2b3c4d5e6f7` (opencode) |
| Cost (USD) | `$0.0135` |
| LLM calls | `2` |
| Tool calls | `3` |
| DLP redactions | `2` intercepted — **0 secrets leaked** |
| Ledger chain | ✅ valid (5 events) |
| Ledger digest | `sha256:…` (head `9f4c2a1b…`) |
```

## Local test

The helper is zero-dependency Node 18+ (`post-comment.mjs`). Run it against an export created
with `--include-events`:

```powershell
node examples/github-action/post-comment.mjs --export path/to/blackbox-session.json --no-comment
```

Run the offline attestation regression tests (synthetic data, no token or network required):

```powershell
node --check examples/github-action/post-comment.mjs
node --test examples/github-action/post-comment.test.mjs examples/github-action/post-comment.contract.test.mjs
```

Optional flags: `--no-comment`, `--no-fail-on-invalid-chain`, `--attestation-out <path>`.
Environment variables: `BBOX_SESSION_EXPORT`, `BBOX_GITHUB_TOKEN` (or `GITHUB_TOKEN`),
`BBOX_COMMENT`, `BBOX_FAIL_ON_INVALID_CHAIN`, `GITHUB_EVENT_PATH`, `GITHUB_REPOSITORY`,
`GITHUB_API_URL`, `GITHUB_STEP_SUMMARY`.
