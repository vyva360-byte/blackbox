# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.0
<#
.SYNOPSIS
    BLACKBOX one-shot verification gate: fmt, clippy (-D warnings), tests, license audit, version.

.DESCRIPTION
    Runs the Phase 0 acceptance gate in one execution:
      cargo fmt --all -- --check
      cargo clippy --workspace --all-targets -- -D warnings
      cargo test --workspace
      cargo deny check licenses
      cargo build --locked -p bbox-cli
      bbox --version  (and checks `bbox --help` lists the core subcommands)

    With -WithSmoke it also runs the runtime gates against an isolated temporary BBOX_HOME:
    policy fixture replay, doctor --verify-chain --audit-egress, ui --headless-smoke and
    proxy --dry-run-smoke. With -Release the build/version/smoke steps use the release binary.

    Exits 0 only when every step passes. Works on Windows PowerShell 7, Linux and macOS.

.EXAMPLE
    pwsh -File ./scripts/verify.ps1

.EXAMPLE
    pwsh -File ./scripts/verify.ps1 -WithSmoke

.EXAMPLE
    pwsh -File ./scripts/verify.ps1 -Release -SkipDeny
#>
[CmdletBinding()]
param(
    [switch]$SkipDeny,
    [switch]$WithSmoke,
    [switch]$Release
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ProgressPreference = 'SilentlyContinue'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $RepoRoot

function Write-Step {
    param([string]$Title, [string]$CommandLine)
    Write-Host ''
    Write-Host "==> $Title" -ForegroundColor Cyan
    Write-Host "    $CommandLine" -ForegroundColor DarkGray
}

function Assert-Tool {
    param([string]$Name, [string]$Hint)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "'$Name' was not found on PATH. $Hint"
    }
}

Assert-Tool 'cargo' 'Install the Rust toolchain from https://rustup.rs and open a new shell.'
if (-not $SkipDeny) {
    Assert-Tool 'cargo-deny' 'Install it with: cargo install cargo-deny --locked'
}
if ($WithSmoke -and -not (Get-Command 'node' -ErrorAction SilentlyContinue)) {
    Write-Host '[warn] node was not found on PATH; the demo/bench helpers need Node.js 18+.' -ForegroundColor Yellow
}

$cargo = (Get-Command 'cargo').Source
$started = [DateTime]::UtcNow
$coreSubcommands = @('wrap', 'proxy', 'log', 'diff', 'rewind', 'policy', 'ui', 'doctor')

try {
    Write-Step 'Formatting check' 'cargo fmt --all -- --check'
    & $cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt --check failed (exit $LASTEXITCODE). Run: cargo fmt --all" }

    Write-Step 'Clippy (warnings are errors)' 'cargo clippy --workspace --all-targets -- -D warnings'
    & $cargo clippy --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed (exit $LASTEXITCODE)." }

    Write-Step 'Workspace tests' 'cargo test --workspace'
    & $cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test --workspace failed (exit $LASTEXITCODE)." }

    if (-not $SkipDeny) {
        Write-Step 'License audit' 'cargo deny check licenses'
        & $cargo deny check licenses
        if ($LASTEXITCODE -ne 0) { throw "cargo deny check licenses failed (exit $LASTEXITCODE)." }
    }
    else {
        Write-Host ''
        Write-Host '[skip] License audit (cargo deny check licenses) skipped by -SkipDeny.' -ForegroundColor Yellow
    }

    $profileArgs = @()
    $profileDir = 'debug'
    if ($Release) {
        $profileArgs = @('--release')
        $profileDir = 'release'
    }
    Write-Step 'Build CLI binary' ("cargo build {0} --locked -p bbox-cli" -f ($profileArgs -join ' ')).Trim()
    & $cargo build @profileArgs --locked -p bbox-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build -p bbox-cli failed (exit $LASTEXITCODE)." }

    $exeName = if ($IsWindows) { 'bbox.exe' } else { 'bbox' }
    $bbox = Join-Path $RepoRoot (Join-Path "target/$profileDir" $exeName)
    if (-not (Test-Path -LiteralPath $bbox)) { throw "Built binary not found at $bbox" }

    Write-Step 'CLI version' "bbox --version  ($bbox)"
    $versionOut = (& $bbox --version 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "bbox --version failed (exit $LASTEXITCODE): $versionOut" }
    if ($versionOut -notmatch '^bbox \d+\.\d+\.\d+') { throw "Unexpected bbox --version output: $versionOut" }
    Write-Host $versionOut

    Write-Step 'CLI help lists the core subcommands' 'bbox --help'
    $helpOut = (& $bbox --help 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "bbox --help failed (exit $LASTEXITCODE)." }
    foreach ($sub in $coreSubcommands) {
        if ($helpOut -notmatch "(?m)^\s+$([regex]::Escape($sub))\b") {
            throw "bbox --help does not list the '$sub' subcommand."
        }
    }
    Write-Host ("  found {0} core subcommands: {1}" -f $coreSubcommands.Count, ($coreSubcommands -join ', '))

    if ($WithSmoke) {
        $smokeHome = Join-Path ([System.IO.Path]::GetTempPath()) ("bbox-verify-smoke-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $smokeHome -Force | Out-Null
        $oldHome = $env:BBOX_HOME
        try {
            $env:BBOX_HOME = $smokeHome

            Write-Step 'Policy fixture (strict + rogue_session.json)' 'bbox policy test --file examples/blackbox.strict.yaml --fixture tests/fixtures/rogue_session.json'
            & $bbox policy test --file examples/blackbox.strict.yaml --fixture tests/fixtures/rogue_session.json
            if ($LASTEXITCODE -ne 0) { throw "policy fixture test failed (exit $LASTEXITCODE)." }

            Write-Step 'Zero-telemetry / ledger audit' 'bbox doctor --verify-chain --audit-egress'
            & $bbox doctor --verify-chain --audit-egress
            if ($LASTEXITCODE -ne 0) { throw "bbox doctor failed (exit $LASTEXITCODE)." }

            Write-Step 'Embedded Web Inspector smoke' 'bbox ui --headless-smoke'
            & $bbox ui --headless-smoke
            if ($LASTEXITCODE -ne 0) { throw "bbox ui --headless-smoke failed (exit $LASTEXITCODE)." }

            Write-Step 'Proxy dry-run smoke' 'bbox proxy --port 0 --dry-run-smoke --no-ui'
            & $bbox proxy --port 0 --dry-run-smoke --no-ui
            if ($LASTEXITCODE -ne 0) { throw "bbox proxy --dry-run-smoke failed (exit $LASTEXITCODE)." }
        }
        finally {
            if ($null -eq $oldHome) {
                Remove-Item Env:BBOX_HOME -ErrorAction SilentlyContinue
            }
            else {
                $env:BBOX_HOME = $oldHome
            }
            Remove-Item -LiteralPath $smokeHome -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $elapsed = [Math]::Round(([DateTime]::UtcNow - $started).TotalSeconds, 1)
    Write-Host ''
    Write-Host ("PASS: BLACKBOX verification gate completed in {0}s (fmt, clippy, tests{1}, build, bbox {2}{3})." -f `
            $elapsed, $(if ($SkipDeny) { '' } else { ', licenses' }), $versionOut.Replace('bbox ', ''), $(if ($WithSmoke) { ', runtime smoke' } else { '' })) -ForegroundColor Green
    exit 0
}
catch {
    Write-Host ''
    Write-Host ("FAIL: {0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
