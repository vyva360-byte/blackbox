# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.0
<#
.SYNOPSIS
    Measures BLACKBOX SSE proxy pass-through latency overhead (direct vs. through bbox proxy).

.DESCRIPTION
    Starts a mock OpenAI-compatible SSE upstream (scripts/bench/upstream.mjs) and the real
    `bbox proxy` (policy: observe, no UI) on free loopback ports, then runs
    scripts/bench/client.mjs. Each mock upstream chunk carries its high-resolution send
    timestamp (sent_at_ms) and is emitted every -IntervalMs milliseconds. The client measures
    each chunk's transit delay (arrival minus sent_at_ms) on the direct and proxied requests
    of every pair and reports the added per-chunk overhead (proxy delay minus direct delay)
    as p50 / p95 / p99 in milliseconds, so upstream timer jitter cancels out.

    The blueprint performance budget is p95 < 4 ms per chunk (default -ThresholdMs 4).
    Results replace the block between <!-- BENCH:START --> / <!-- BENCH:END --> in
    docs/BENCHMARKS.md (rows accumulate, newest first) unless -NoWrite is passed.

    Requires: PowerShell 7+, Node.js 18+ (for the tiny zero-dependency bench helpers), and a
    built `bbox` binary (target/release/bbox, target/debug/bbox, PATH, or -BboxPath).

.EXAMPLE
    pwsh -File ./scripts/bench-proxy.ps1

.EXAMPLE
    pwsh -File ./scripts/bench-proxy.ps1 -Chunks 300 -Requests 10 -Enforce
#>
[CmdletBinding()]
param(
    [int]$Chunks = 200,
    [int]$Requests = 5,
    [int]$IntervalMs = 2,
    [double]$ThresholdMs = 4.0,
    [string]$BboxPath = "",
    [switch]$NoWrite,
    [switch]$Enforce,
    [string]$OutFile = "docs/BENCHMARKS.md"
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $RepoRoot 'scripts/bench/client.mjs'))) {
    throw "Run this script from a BLACKBOX checkout (repo root: $RepoRoot)."
}
if ($Chunks -lt 1) { throw "-Chunks must be >= 1" }
if ($Requests -lt 1) { throw "-Requests must be >= 1" }
if ($IntervalMs -lt 0) { throw "-IntervalMs must be >= 0" }

function Get-FreeTcpPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try {
        return ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    } finally {
        $listener.Stop()
    }
}

function Resolve-BboxBinary {
    param([string]$Explicit, [string]$Root)
    if ($Explicit) {
        if (Test-Path -LiteralPath $Explicit) { return (Resolve-Path -LiteralPath $Explicit).Path }
        throw "bbox binary not found at '$Explicit'."
    }
    $exeName = if ($IsWindows) { 'bbox.exe' } else { 'bbox' }
    $candidates = @(
        (Join-Path $Root "target/release/$exeName"),
        (Join-Path $Root "target/debug/$exeName")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { return (Resolve-Path -LiteralPath $candidate).Path }
    }
    $cmd = Get-Command 'bbox' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "bbox binary not found. Build it first: cargo build --release -p bbox-cli (or pass -BboxPath)."
}

$script:drainTasks = [System.Collections.Generic.List[System.Threading.Tasks.Task]]::new()

function Start-BenchChild {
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
    foreach ($key in $Environment.Keys) {
        $psi.Environment[[string]$key] = [string]$Environment[$key]
    }
    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    if (-not $proc.Start()) { throw "Failed to start $FilePath" }
    # Drain stdout/stderr asynchronously so chatty children can never block on full pipes.
    $script:drainTasks.Add($proc.StandardOutput.ReadToEndAsync())
    $script:drainTasks.Add($proc.StandardError.ReadToEndAsync())
    return $proc
}

function Stop-BenchChild {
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

function Wait-HttpOk {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutSec = 20,
        [System.Diagnostics.Process]$Process
    )
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    $lastError = 'no response yet'
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($null -ne $Process -and $Process.HasExited) {
            throw "Process exited early (exit code $($Process.ExitCode)) while waiting for $Url"
        }
        try {
            $resp = Invoke-WebRequest -Uri $Url -TimeoutSec 2 -ErrorAction Stop
            if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300) { return }
            $lastError = "HTTP $($resp.StatusCode)"
        } catch {
            $lastError = $_.Exception.Message
        }
        Start-Sleep -Milliseconds 150
    }
    throw "Timed out after $TimeoutSec s waiting for $Url ($lastError)"
}

function Update-BenchmarksFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Row,
        [string]$Header
    )
    $startMarker = '<!-- BENCH:START -->'
    $endMarker = '<!-- BENCH:END -->'
    if (-not (Test-Path -LiteralPath $Path)) {
        $content = @(
            '# BLACKBOX Proxy Benchmarks',
            '',
            'Measured by `scripts/bench-proxy.ps1`: SSE chunk pass-through overhead of `bbox proxy`',
            '(Tokio/Axum streaming tee, policy `observe`) versus calling the same mock OpenAI-compatible',
            'SSE upstream directly. Threshold: **p95 < 4 ms per chunk**.',
            '',
            $startMarker,
            $endMarker,
            ''
        ) -join "`n"
        $dir = Split-Path -Parent $Path
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
        Set-Content -LiteralPath $Path -Value $content -NoNewline -Encoding utf8
    }
    $raw = Get-Content -LiteralPath $Path -Raw
    if ($raw -notmatch [regex]::Escape($startMarker) -or $raw -notmatch [regex]::Escape($endMarker)) {
        $raw = $raw.TrimEnd() + "`n`n$startMarker`n$endMarker`n"
    }
    $pattern = '(?s)' + [regex]::Escape($startMarker) + '(.*?)' + [regex]::Escape($endMarker)
    $existing = @()
    $m = [regex]::Match($raw, $pattern)
    if ($m.Success) {
        foreach ($line in ($m.Groups[1].Value -split "`r?`n")) {
            if ($line.StartsWith('| 20')) { $existing += $line.Trim() }
        }
    }
    $rows = @($Row.Trim()) + $existing | Select-Object -First 20
    $table = @(
        $Header,
        '',
        '| Date (UTC) | Environment | Chunks / request | Requests | p50 overhead | p95 overhead | p99 overhead | Budget | Verdict |',
        '| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |'
    ) + $rows
    $block = "$startMarker`n" + ($table -join "`n") + "`n$endMarker"
    $updated = [regex]::Replace($raw, $pattern, { param($match) $block })
    Set-Content -LiteralPath $Path -Value $updated -NoNewline -Encoding utf8
}

$node = (Get-Command 'node' -ErrorAction SilentlyContinue)
if (-not $node) {
    throw "Node.js 18+ is required for the benchmark helpers (scripts/bench/*.mjs) but 'node' was not found on PATH."
}
$nodeExe = $node.Source
$bbox = Resolve-BboxBinary -Explicit $BboxPath -Root $RepoRoot
$upstreamPort = Get-FreeTcpPort
$proxyPort = Get-FreeTcpPort
while ($proxyPort -eq $upstreamPort) { $proxyPort = Get-FreeTcpPort }

$tempHome = Join-Path ([System.IO.Path]::GetTempPath()) ("bbox-bench-" + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $tempHome -Force)
$readyFile = Join-Path $tempHome 'upstream.ready'
$upstreamProc = $null
$proxyProc = $null

try {
    $nodeVersion = (& $nodeExe --version 2>$null | Select-Object -First 1)
    $bboxVersion = (& $bbox --version 2>$null | Select-Object -First 1)
    Write-Host "[bench] bbox:   $bbox ($bboxVersion)"
    Write-Host "[bench] node:   $nodeVersion ($nodeExe)"
    Write-Host "[bench] upstream mock: http://127.0.0.1:$upstreamPort (chunks=$Chunks, interval=${IntervalMs}ms)"
    Write-Host "[bench] bbox proxy:    http://127.0.0.1:$proxyPort (policy=observe, no UI)"

    $upstreamArgs = @(
        (Join-Path $RepoRoot 'scripts/bench/upstream.mjs'),
        '--port', "$upstreamPort",
        '--chunks', "$Chunks",
        '--interval-ms', "$IntervalMs",
        '--ready-file', $readyFile
    )
    $upstreamProc = Start-BenchChild -FilePath $nodeExe -Arguments $upstreamArgs -WorkingDirectory $RepoRoot

    $proxyArgs = @(
        'proxy',
        '--port', "$proxyPort",
        '--policy', 'observe',
        '--budget', '100',
        '--no-ui'
    )
    $proxyEnv = @{
        BBOX_HOME = $tempHome
        BBOX_UPSTREAM_OPENAI = "http://127.0.0.1:$upstreamPort"
        NO_COLOR = '1'
    }
    $proxyProc = Start-BenchChild -FilePath $bbox -Arguments $proxyArgs -WorkingDirectory $RepoRoot -Environment $proxyEnv

    Wait-HttpOk -Url "http://127.0.0.1:$upstreamPort/health" -TimeoutSec 20 -Process $upstreamProc
    Wait-HttpOk -Url "http://127.0.0.1:$proxyPort/health" -TimeoutSec 25 -Process $proxyProc

    $clientScript = Join-Path $RepoRoot 'scripts/bench/client.mjs'
    $clientArgs = @(
        $clientScript,
        '--direct-url', "http://127.0.0.1:$upstreamPort/v1/chat/completions",
        '--proxy-url', "http://127.0.0.1:$proxyPort/v1/openai/v1/chat/completions",
        '--chunks', "$Chunks",
        '--requests', "$Requests",
        '--warmup', '1',
        '--threshold-ms', "$ThresholdMs",
        '--json'
    )
    Write-Host "[bench] running $Requests measured request pairs (+1 warm-up pair) ..."
    $clientOutput = & $nodeExe @clientArgs 2>&1
    $clientExit = $LASTEXITCODE
    $clientText = ($clientOutput | ForEach-Object { "$_" }) -join "`n"
    if ($clientExit -ne 0) {
        throw "bench client failed (exit $clientExit):`n$clientText"
    }
    $result = $clientText | ConvertFrom-Json
    if (-not $result -or -not $result.overhead_ms) {
        throw "bench client returned unexpected output:`n$clientText"
    }

    $p50 = [double]$result.overhead_ms.p50
    $p95 = [double]$result.overhead_ms.p95
    $p99 = [double]$result.overhead_ms.p99
    $passed = [bool]$result.pass
    $verdict = if ($passed) { 'PASS' } else { 'WARN (above budget)' }

    Write-Host ''
    Write-Host "  SSE chunks: $Chunks per request x $Requests requests (+ warm-up)"
    Write-Host ("  Per-chunk overhead (proxy - direct): p50={0:N3} ms  p95={1:N3} ms  p99={2:N3} ms  max={3:N3} ms" -f $p50, $p95, $p99, [double]$result.overhead_ms.max)
    if ($null -ne $result.direct_chunk_delay_ms -and $null -ne $result.proxy_chunk_delay_ms) {
        Write-Host ("  Per-chunk transit delay (median):   direct={0:N3} ms  proxy={1:N3} ms  (method: {2})" -f [double]$result.direct_chunk_delay_ms.p50, [double]$result.proxy_chunk_delay_ms.p50, [string]$result.method)
    }
    Write-Host ("  Time-to-first-token overhead:       median={0:N3} ms  p95={1:N3} ms" -f [double]$result.ttft_overhead_ms.p50, [double]$result.ttft_overhead_ms.p95)
    Write-Host ("  Total duration (median):            direct={0:N1} ms  proxy={1:N1} ms" -f [double]$result.direct_total_ms.p50, [double]$result.proxy_total_ms.p50)
    Write-Host ("  Budget: p95 < {0} ms  ->  {1}" -f $ThresholdMs, $verdict)

    if (-not $NoWrite) {
        $outPath = if ([System.IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path $RepoRoot $OutFile }
        $stamp = [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm')
        $envDescRaw = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        $envDesc = ($envDescRaw -replace '\|', '/').Trim()
        $cpuCount = [Environment]::ProcessorCount
        $envCell = "$envDesc, $cpuCount vCPU, Node $nodeVersion, $bboxVersion"
        $envCell = ($envCell -replace '\|', '/').Trim()
        $verdictCell = if ($passed) { '✅ PASS' } else { '⚠️ WARN' }
        $row = "| $stamp | $envCell | $Chunks | $Requests | $('{0:N2}' -f $p50) ms | $('{0:N2}' -f $p95) ms | $('{0:N2}' -f $p99) ms | p95 < $ThresholdMs ms | $verdictCell |"
        $header = "_Last run: $stamp UTC via ``scripts/bench-proxy.ps1``._"
        Update-BenchmarksFile -Path $outPath -Row $row -Header $header
        Write-Host "[bench] results written to $outPath"
    }

    if ($Enforce -and -not $passed) {
        Write-Error ("p95 overhead {0:N3} ms exceeds the {1} ms budget." -f $p95, $ThresholdMs)
        exit 1
    }
    exit 0
} finally {
    Stop-BenchChild -Process $proxyProc
    Stop-BenchChild -Process $upstreamProc
    Start-Sleep -Milliseconds 150
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        try {
            if (Test-Path -LiteralPath $tempHome) { Remove-Item -LiteralPath $tempHome -Recurse -Force }
            break
        } catch {
            Start-Sleep -Milliseconds 200
        }
    }
}
