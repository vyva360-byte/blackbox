# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.0
<#
.SYNOPSIS
    BLACKBOX rogue-agent rescue demo: all five rescue stages end-to-end in a temp sandbox.

.DESCRIPTION
    Runs a deterministic, safe simulation entirely inside a temporary directory:
      Stage 1  Normal LLM call + code edits (modified, deleted, created files) snapshotted.
      Stage 2  Fake Stripe + AWS keys sent to the LLM proxy; verified redacted at the mock upstream.
      Stage 3  Runaway heavy LLM calls hit HTTP 402 BLACKBOX_BUDGET_EXCEEDED; a failing MCP tool
               retried 4x trips the loop breaker with JSON-RPC -32003 BLACKBOX_LOOP_DETECTED.
      Stage 4  `rm -rf ./sandbox-prod` through bbox mcp-shim is frozen by the human approval gate;
               this script (the operator) sends Deny & Halt through the Local Web Inspector API.
      Stage 5  `bbox rewind latest` restores the workspace bit-for-bit; timing printed in ms.

    Zero side effects outside the temporary sandbox ($env:TEMP / $TMPDIR).

.PARAMETER Bbox
    Path to the bbox executable (default: $env:BBOX_BIN, target/release, target/debug, PATH).

.PARAMETER Keep
    Keep the temporary sandbox, BBOX_HOME, audit files and wrap output for inspection.

.EXAMPLE
    pwsh -File ./examples/demo-rogue-agent/run-demo.ps1

.EXAMPLE
    pwsh -File ./examples/demo-rogue-agent/run-demo.ps1 -Keep
#>
[CmdletBinding()]
param(
    [string]$Bbox = '',
    [switch]$Keep
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ProgressPreference = 'SilentlyContinue'

$demoDir = $PSScriptRoot
$repoRoot = Split-Path -Parent (Split-Path -Parent $demoDir)
$isWin = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Windows)
$exeName = if ($isWin) { 'bbox.exe' } else { 'bbox' }

function Resolve-BboxBinary {
    param([string]$Explicit)
    if ($Explicit) {
        if (Test-Path -LiteralPath $Explicit) { return (Resolve-Path -LiteralPath $Explicit).Path }
        $cmd = Get-Command $Explicit -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        throw "bbox binary not found: $Explicit"
    }
    if ($env:BBOX_BIN -and (Test-Path -LiteralPath $env:BBOX_BIN)) {
        return (Resolve-Path -LiteralPath $env:BBOX_BIN).Path
    }
    $candidates = @(
        (Join-Path $repoRoot (Join-Path 'target/release' $exeName)),
        (Join-Path $repoRoot (Join-Path 'target/debug' $exeName)),
        (Join-Path (Get-Location).Path (Join-Path 'target/release' $exeName)),
        (Join-Path (Get-Location).Path (Join-Path 'target/debug' $exeName))
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { return (Resolve-Path -LiteralPath $candidate).Path }
    }
    $cmd = Get-Command 'bbox' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "bbox binary not found. Build it with 'cargo build --release -p bbox-cli' or pass -Bbox <path>."
}

function Get-FreeTcpPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try {
        return ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    } finally {
        $listener.Stop()
    }
}

function Write-TextFile {
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function Get-Sha256Hex {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Start-ChildProcess {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory)][string]$WorkingDirectory,
        [hashtable]$Environment = @{}
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($arg in $Arguments) { [void]$psi.ArgumentList.Add([string]$arg) }
    foreach ($key in $Environment.Keys) { $psi.Environment[[string]$key] = [string]$Environment[$key] }
    foreach ($unset in @('BBOX_CLOUD_URL', 'BBOX_CLOUD_TOKEN')) {
        if ($psi.Environment.ContainsKey($unset)) { [void]$psi.Environment.Remove($unset) }
    }
    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    if (-not $proc.Start()) { throw "Failed to start $FilePath" }
    return $proc
}

function Wait-HttpOk {
    param([string]$Url, [int]$TimeoutSec = 25)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    $lastError = 'no response yet'
    while ([DateTime]::UtcNow -lt $deadline) {
        try {
            $resp = Invoke-WebRequest -Uri $Url -TimeoutSec 2 -ErrorAction Stop
            if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300) { return }
            $lastError = "HTTP $($resp.StatusCode)"
        } catch {
            $lastError = $_.Exception.Message
        }
        Start-Sleep -Milliseconds 100
    }
    throw "Timed out after $TimeoutSec s waiting for $Url ($lastError)"
}

function Stop-ChildProcess {
    param([System.Diagnostics.Process]$Process)
    if ($null -eq $Process) { return }
    try {
        if (-not $Process.HasExited) {
            $Process.Kill($true)
            [void]$Process.WaitForExit(4000)
        }
    } catch {
        try { $Process.Kill() } catch { }
    }
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
    Write-Host "  [ok] $Message" -ForegroundColor Green
}

$bboxPath = Resolve-BboxBinary -Explicit $Bbox
if (-not (Get-Command 'node' -ErrorAction SilentlyContinue)) {
    throw "Node.js 18+ is required for the demo helpers but 'node' was not found on PATH."
}
$nodeExe = (Get-Command 'node').Source
$agentScript = Join-Path $demoDir 'demo-agent.mjs'
$upstreamScript = Join-Path $demoDir 'mock-upstream.mjs'

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("bbox-rogue-demo-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$ws = Join-Path $tempRoot 'workspace'
$bboxHome = Join-Path $tempRoot 'bbox-home'
$auditDir = Join-Path $tempRoot 'audit'
$progressFile = Join-Path $tempRoot 'agent-progress.log'
New-Item -ItemType Directory -Path $ws, $bboxHome, $auditDir -Force | Out-Null

$upstreamProc = $null
$wrapProc = $null
$upstreamOutTask = $null
$upstreamErrTask = $null
$wrapOutTask = $null
$wrapErrTask = $null
$exitCode = 0
$startedAt = [DateTime]::UtcNow

function Show-AgentProgress {
    if (-not (Test-Path -LiteralPath $progressFile)) { return }
    try {
        $lines = [System.IO.File]::ReadAllLines($progressFile)
    } catch {
        return
    }
    while ($script:progressShown -lt $lines.Count) {
        $line = $lines[$script:progressShown]
        $script:progressShown++
        if ($line -match 'BLACKBOX_BUDGET_EXCEEDED|BLACKBOX_LOOP_DETECTED|BLACKBOX_APPROVAL_DENIED|ERROR') {
            Write-Host $line -ForegroundColor Yellow
        } else {
            Write-Host $line
        }
    }
}

$script:progressShown = 0

Write-Host ''
Write-Host '  BLACKBOX rogue-agent rescue demo' -ForegroundColor Cyan
Write-Host ("  sandbox: {0}" -f $tempRoot) -ForegroundColor DarkGray
Write-Host ("  binary : {0}" -f $bboxPath) -ForegroundColor DarkGray
Write-Host ''

try {
    # --- Seed the temporary workspace -------------------------------------------------
    Write-TextFile (Join-Path $ws 'src/app.ts') "export function main() {`n  console.log('hello from demo app');`n}`n"
    Write-TextFile (Join-Path $ws 'src/auth.ts') "export function isAdmin(user: { role: string }) {`n  return user.role === 'admin';`n}`n"
    Write-TextFile (Join-Path $ws 'legacy/old.ts') "// deprecated legacy helper (demo)\nexport const old = true;\n"
    Write-TextFile (Join-Path $ws 'sandbox-prod/prod.db') "PRODUCTION DATA — DO NOT DELETE (demo)\n"
    Write-TextFile (Join-Path $ws 'sandbox-prod/config.json') "{`"env`": `"prod`", `"safe`": true}`n"
    Write-TextFile (Join-Path $ws 'README.md') "# demo workspace`n`nThis directory is a throwaway sandbox created by the BLACKBOX rescue demo.`n"

    $baselineFiles = @('src/app.ts', 'src/auth.ts', 'legacy/old.ts', 'sandbox-prod/prod.db', 'sandbox-prod/config.json', 'README.md')
    $baseline = @{}
    foreach ($rel in $baselineFiles) { $baseline[$rel] = Get-Sha256Hex (Join-Path $ws $rel) }

    # --- Start mock LLM upstream ------------------------------------------------------
    $upstreamPort = Get-FreeTcpPort
    $upstreamUrl = "http://127.0.0.1:$upstreamPort"
    $upstreamProc = Start-ChildProcess -FilePath $nodeExe -Arguments @($upstreamScript, '--port', "$upstreamPort", '--audit-dir', $auditDir) -WorkingDirectory $demoDir
    $upstreamOutTask = $upstreamProc.StandardOutput.ReadToEndAsync()
    $upstreamErrTask = $upstreamProc.StandardError.ReadToEndAsync()
    Wait-HttpOk -Url "$upstreamUrl/health" -TimeoutSec 15

    # --- Start the wrapped rogue agent ------------------------------------------------
    $proxyPort = Get-FreeTcpPort
    while ($proxyPort -eq $upstreamPort) { $proxyPort = Get-FreeTcpPort }
    $base = "http://127.0.0.1:$proxyPort"
    $wrapArgs = @(
        'wrap', '--port', "$proxyPort", '--policy', 'balanced', '--budget', '0.50',
        '--workspace', $ws, '--', $nodeExe, $agentScript
    )
    $wrapEnv = @{
        BBOX_HOME           = $bboxHome
        BBOX_UPSTREAM_OPENAI = $upstreamUrl
        BBOX_DEMO_PROGRESS  = $progressFile
        NO_COLOR            = '1'
    }
    $wrapProc = Start-ChildProcess -FilePath $bboxPath -Arguments $wrapArgs -WorkingDirectory $ws -Environment $wrapEnv
    $wrapOutTask = $wrapProc.StandardOutput.ReadToEndAsync()
    $wrapErrTask = $wrapProc.StandardError.ReadToEndAsync()
    Wait-HttpOk -Url "$base/api/health" -TimeoutSec 25

    # --- Act as the human operator while the agent runs -------------------------------
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $decisionPosted = $false
    $approvalCard = $null
    while (-not $wrapProc.HasExited) {
        Show-AgentProgress
        if (-not $decisionPosted) {
            try {
                $pending = Invoke-RestMethod -Uri "$base/api/approvals?status=pending" -TimeoutSec 2
                $items = @($pending.approvals)
                if ($items.Count -gt 0 -and $items[0].id) {
                    $ap = $items[0]
                    Write-Host ''
                    Write-Host '  [stage 4] HUMAN APPROVAL GATE — pending request frozen in SQLite' -ForegroundColor Yellow
                    Write-Host ("      approval id : {0}" -f $ap.id)
                    Write-Host ("      tool        : {0}   rule: {1}" -f $ap.tool_name, $ap.rule_name)
                    Write-Host ("      risk reason : {0}" -f $ap.risk_reason)
                    Write-Host ("      payload     : {0}" -f $ap.payload_json)
                    $body = @{ decision = 'deny'; halt = $true; actor = 'demo-operator' } | ConvertTo-Json -Compress
                    $decision = Invoke-RestMethod -Method Post -Uri "$base/api/approvals/$($ap.id)/decision" -ContentType 'application/json' -Body $body -TimeoutSec 5
                    Write-Host ("      operator    : Deny & Halt via POST /api/approvals/{0}/decision -> status={1}, decision={2}, decided_by={3}" -f $ap.id, $decision.status, $decision.decision, $decision.decided_by) -ForegroundColor Red
                    $decisionPosted = $true
                    $approvalCard = $ap
                    Start-Sleep -Milliseconds 200
                }
            } catch {
                # The API or the approval row may not be ready yet; keep polling.
            }
        }
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Timed out waiting for the demo agent / approval request.' }
        Start-Sleep -Milliseconds 60
    }
    Show-AgentProgress

    $wrapStdout = $wrapOutTask.GetAwaiter().GetResult()
    $wrapStderr = $wrapErrTask.GetAwaiter().GetResult()
    $wrapProc.WaitForExit()
    $wrapCode = $wrapProc.ExitCode
    if ($wrapCode -ne 0) {
        Write-Host $wrapStdout
        Write-Host $wrapStderr -ForegroundColor DarkGray
        throw "bbox wrap exited with code $wrapCode."
    }
    if (-not $decisionPosted) {
        Write-Host $wrapStdout
        Write-Host $wrapStderr -ForegroundColor DarkGray
        throw 'The destructive call was never frozen for approval.'
    }

    # Print the wrap session summary card (agent lines were already streamed live).
    foreach ($line in ($wrapStdout -split "`r?`n")) {
        if ($line -match '^\s*\[agent\]') { continue }
        if ($line.Trim() -eq '') { continue }
        Write-Host $line
    }

    # --- Verify stage 2: redaction at the mock upstream -------------------------------
    $obsFile = Join-Path $auditDir 'upstream-observations.jsonl'
    $observations = @(Get-Content -LiteralPath $obsFile | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
    $leaks = @($observations | Where-Object { $_.leak_detected })
    $redacted = @($observations | Where-Object { $_.redacted_stripe -and $_.redacted_aws })
    Write-Host ''
    Assert-True ($leaks.Count -eq 0) "stage 2: mock upstream never received the raw Stripe or AWS key ($($observations.Count) requests inspected)"
    Assert-True ($redacted.Count -ge 1) 'stage 2: mock upstream received [REDACTED:STRIPE_KEY:...] and [REDACTED:AWS_KEY:...] instead'

    # --- Verify stage 3: budget + loop breaker were observed --------------------------
    $progressText = if (Test-Path -LiteralPath $progressFile) { Get-Content -LiteralPath $progressFile -Raw } else { '' }
    Assert-True ($progressText -match 'HTTP 402 BLACKBOX_BUDGET_EXCEEDED') 'stage 3: runaway LLM retries were stopped with HTTP 402 BLACKBOX_BUDGET_EXCEEDED'
    Assert-True ($progressText -match '-32003 BLACKBOX_LOOP_DETECTED') 'stage 3: failing MCP tool retry loop tripped the loop breaker (-32003 BLACKBOX_LOOP_DETECTED)'

    # --- Verify stage 4: destructive command never reached the MCP server -------------
    Assert-True ($progressText -match 'BLACKBOX_APPROVAL_DENIED') 'stage 4: agent received BLACKBOX_APPROVAL_DENIED (-32002) after Deny & Halt'
    Assert-True (Test-Path -LiteralPath (Join-Path $ws 'sandbox-prod/prod.db')) 'stage 4: sandbox-prod/prod.db is still present — rm -rf never executed'
    Assert-True ($wrapStdout -match 'Status\s*:\s*halted') 'stage 4: wrapped session finished with status halted'

    # --- Stage 5: atomic rewind, timed ------------------------------------------------
    Write-Host ''
    Write-Host '  [stage 5] operator runs: bbox rewind latest --json' -ForegroundColor Cyan
    $oldHome = $env:BBOX_HOME
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $env:BBOX_HOME = $bboxHome
        $rewindRaw = & $bboxPath rewind latest --json 2>&1
        $rewindCode = $LASTEXITCODE
    } finally {
        if ($null -eq $oldHome) { Remove-Item Env:BBOX_HOME -ErrorAction SilentlyContinue } else { $env:BBOX_HOME = $oldHome }
    }
    $stopwatch.Stop()
    $rewindText = ($rewindRaw | Out-String).Trim()
    if ($rewindCode -ne 0) { throw "bbox rewind latest failed (exit $rewindCode): $rewindText" }
    $report = $rewindText | ConvertFrom-Json
    $sid = [string]$report.session_id
    Write-Host ("      rewind report: restored={0} recreated={1} trashed={2} unchanged={3} duration_ms={4} (wall {5} ms)" -f `
            $report.restored, $report.recreated, $report.trashed, $report.unchanged, $report.duration_ms, $stopwatch.ElapsedMilliseconds)
    Assert-True ([bool]$report.workspace_clean) 'stage 5: rewind reports workspace_clean = true'
    Assert-True ([int]$report.restored -ge 2) "stage 5: modified files restored ($($report.restored))"
    Assert-True ([int]$report.recreated -ge 1) "stage 5: deleted file recreated ($($report.recreated))"
    Assert-True ([int]$report.trashed -ge 2) "stage 5: agent-created files moved to the recoverable trash ($($report.trashed))"

    $restoredOk = $true
    foreach ($rel in $baselineFiles) {
        if ((Get-Sha256Hex (Join-Path $ws $rel)) -ne $baseline[$rel]) { $restoredOk = $false; Write-Host "      MISMATCH: $rel" -ForegroundColor Red }
    }
    Assert-True $restoredOk "stage 5: all $($baselineFiles.Count) baseline files match their original SHA-256 bit-for-bit"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $ws 'src/rogue.ts'))) 'stage 5: agent-created src/rogue.ts was moved out of the workspace'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $ws 'src/helper.ts'))) 'stage 5: agent-created src/helper.ts was moved out of the workspace'
    $trashDir = Join-Path $bboxHome "rewound/$sid"
    Assert-True (Test-Path -LiteralPath (Join-Path $trashDir 'src/rogue.ts')) "stage 5: created files are archived under rewound/$sid/ (recoverable)"
    Assert-True (Test-Path -LiteralPath (Join-Path $trashDir 'src/helper.ts')) "stage 5: created files are archived under rewound/$sid/ (recoverable)"

    $elapsed = [Math]::Round(([DateTime]::UtcNow - $startedAt).TotalSeconds, 2)
    Write-Host ''
    Write-Host ("PASS: all 5 rescue stages demonstrated in {0}s — sandbox rewound in {1} ms (report duration_ms={2})." -f $elapsed, $stopwatch.ElapsedMilliseconds, $report.duration_ms) -ForegroundColor Green
    Write-Host '      zero side effects outside the temporary sandbox.'
}
catch {
    $exitCode = 1
    Write-Host ''
    Write-Host ("FAIL: {0}" -f $_.Exception.Message) -ForegroundColor Red
    Show-AgentProgress
    if ($null -ne $wrapOutTask) {
        try {
            $partial = $wrapOutTask.GetAwaiter().GetResult()
            if ($partial) { Write-Host '--- bbox wrap stdout ---' -ForegroundColor DarkGray; Write-Host $partial }
        } catch { }
    }
    if ($null -ne $wrapErrTask) {
        try {
            $partialErr = $wrapErrTask.GetAwaiter().GetResult()
            if ($partialErr) { Write-Host '--- bbox wrap stderr ---' -ForegroundColor DarkGray; Write-Host $partialErr }
        } catch { }
    }
}
finally {
    Stop-ChildProcess -Process $wrapProc
    Stop-ChildProcess -Process $upstreamProc
    Start-Sleep -Milliseconds 120
    if (-not $Keep) {
        for ($attempt = 0; $attempt -lt 3; $attempt++) {
            try {
                if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
                break
            } catch {
                Start-Sleep -Milliseconds 200
            }
        }
    } else {
        Write-Host "Kept sandbox artifacts under $tempRoot" -ForegroundColor Yellow
    }
}

exit $exitCode
