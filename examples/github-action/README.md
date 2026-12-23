# Verified by BLACKBOX — GitHub Action

Attach a concise, verifiable attestation of an AI-agent session to every pull request:
cost in USD, LLM calls, tool calls, DLP secret-redaction count, SHA-256 ledger digest and
hash-chain integrity.

The action reads a session export created locally by the BLACKBOX CLI:

```powershell
bbox export --session latest --out blackbox-session.json
```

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
2. Writes `blackbox-attestation.json` in the working directory and appends the badge to
   `$GITHUB_STEP_SUMMARY`.
3. Creates a PR comment tagged with `<!-- BLACKBOX-ATTESTATION -->`, or updates the existing
   one on later runs.
4. Fails the step when `chain.valid` is `false` (unless `fail-on-invalid-chain: 'false'`).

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

The helper is zero-dependency Node 18+ (`post-comment.mjs`). Run it against any export:

```powershell
node examples/github-action/post-comment.mjs --export path/to/blackbox-session.json --no-comment
```

Optional flags: `--no-comment`, `--no-fail-on-invalid-chain`, `--attestation-out <path>`.
Environment variables: `BBOX_SESSION_EXPORT`, `BBOX_GITHUB_TOKEN` (or `GITHUB_TOKEN`),
`BBOX_COMMENT`, `BBOX_FAIL_ON_INVALID_CHAIN`, `GITHUB_EVENT_PATH`, `GITHUB_REPOSITORY`,
`GITHUB_API_URL`, `GITHUB_STEP_SUMMARY`.
