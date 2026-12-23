# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.0
<#
.SYNOPSIS
    End-to-end create + modify + delete + rewind roundtrip for BLACKBOX.

.DESCRIPTION
    Creates an isolated workspace and BBOX_HOME under -TempDir (default: system temp),
    records baseline SHA-256 hashes, wraps a child PowerShell 7 process with `bbox wrap`
    that modifies 10 files, deletes 2 files and creates 3 new files, then runs
    `bbox diff latest --json` and `bbox rewind latest --json`. Verifies that:
      * modified files are restored bit-for-bit to the baseline SHA-256,
      * deleted files are recreated with the original content,
      * newly created files are moved to <BBOX_HOME>/rewound/<session-id>/ with intact content,
      * the rewind report says workspace_clean = true.

    The same flow runs on Windows (NTFS, exercising the sharing-violation retry path)
    and on Linux/macOS.

.PARAMETER TempDir
    Parent directory for the temporary workspace and BBOX_HOME. Defaults to
    <system temp>/bbox-rewind-test.

.PARAMETER Bbox
    Path to the bbox executable. When omitted: $env:BBOX_BIN, target/release, target/debug,
    then `bbox` from PATH.

.PARAMETER Keep
    Keep the temporary workspace and BBOX_HOME after the test for inspection.

.EXAMPLE
    pwsh -File ./scripts/test-rewind-ntfs.ps1
    pwsh -File ./scripts/test-rewind-ntfs.ps1 -TempDir "$env:TEMP\bbox-rewind-test" -Bbox ./target/release/bbox
#>
[CmdletBinding()]
param(
    [string]$TempDir = (Join-Path ([System.IO.Path]::GetTempPath()) 'bbox-rewind-test'),
    [string]$Bbox = '',
    [switch]$Keep
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandUseErrorActionPreference = $false

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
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
    throw "bbox binary not found. Build it first with 'cargo build -p bbox-cli' or pass -Bbox <path>."
}

function Write-TextFile {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function Get-Sha256Hex {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
    Write-Host "  PASS  $Message" -ForegroundColor Green
}

$bboxPath = Resolve-BboxBinary -Explicit $Bbox
Write-Host "BLACKBOX binary : $bboxPath"

if (-not (Test-Path -LiteralPath $TempDir)) {
    New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
}
$root = Join-Path $TempDir ("run-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$ws = Join-Path $root 'workspace'
$bboxHome = Join-Path $root 'bbox-home'
$oldHome = $env:BBOX_HOME
$exitCode = 0

try {
    # Baseline: 10 files that will be modified, 2 that will be deleted, plus 2 untouched keepers.
    New-Item -ItemType Directory -Path (Join-Path $ws 'mod') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $ws 'delete') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $ws 'keepdir') -Force | Out-Null
    $tracked = @()
    for ($i = 1; $i -le 10; $i++) {
        $rel = 'mod/file{0:D2}.txt' -f $i
        Write-TextFile (Join-Path $ws $rel) ("baseline content for file {0:D2}`n" -f $i)
        $tracked += $rel
    }
    Write-TextFile (Join-Path $ws 'delete/delete-01.txt') "delete me one`n"
    Write-TextFile (Join-Path $ws 'delete/delete-02.txt') "delete me two`n"
    Write-TextFile (Join-Path $ws 'keepdir/keep.txt') "keep me exactly as I am`n"
    Write-TextFile (Join-Path $ws 'keepdir/notes.md') "# notes`n"
    $tracked += @('delete/delete-01.txt', 'delete/delete-02.txt', 'keepdir/keep.txt', 'keepdir/notes.md')

    $baseline = @{}
    foreach ($rel in $tracked) { $baseline[$rel] = Get-Sha256Hex (Join-Path $ws $rel) }

    # Child "agent" executed inside `bbox wrap`: modify 10, delete 2, create 3.
    # Uses the current PowerShell 7 host via -EncodedCommand so quoting is identical on all OSes.
    $pwshExe = (Get-Process -Id $PID).Path
    $wsLiteral = $ws.Replace("'", "''")
    $childTemplate = @'
$ErrorActionPreference = 'Stop'
$enc = [System.Text.UTF8Encoding]::new($false)
$ws = '__WS__'
for ($i = 1; $i -le 10; $i++) {
    $rel = 'mod/file{0:D2}.txt' -f $i
    [System.IO.File]::WriteAllText((Join-Path $ws $rel), ("modified content for file {0:D2}`n" -f $i), $enc)
}
Remove-Item -LiteralPath (Join-Path $ws 'delete/delete-01.txt') -Force
Remove-Item -LiteralPath (Join-Path $ws 'delete/delete-02.txt') -Force
New-Item -ItemType Directory -Path (Join-Path $ws 'new/nested') -Force | Out-Null
[System.IO.File]::WriteAllText((Join-Path $ws 'new/new-01.txt'), "created in session one`n", $enc)
[System.IO.File]::WriteAllText((Join-Path $ws 'new/new-02.txt'), "created in session two`n", $enc)
[System.IO.File]::WriteAllText((Join-Path $ws 'new/nested/new-03.txt'), "created in session three`n", $enc)
Start-Sleep -Milliseconds 300
'@
    $childScript = $childTemplate.Replace('__WS__', $wsLiteral)
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($childScript))

    $env:BBOX_HOME = $bboxHome

    Write-Host "`n[1/4] Running wrapped mock agent (modify 10 + delete 2 + create 3)..."
    $wrapLines = & $bboxPath wrap --no-ui --port 0 --policy balanced --budget 5.00 --workspace $ws -- $pwshExe -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
    $wrapCode = $LASTEXITCODE
    if ($wrapLines) { Write-Host (($wrapLines | Out-String).TrimEnd()) }
    Assert-True ($wrapCode -eq 0) "bbox wrap exited 0 (exit code $wrapCode)"

    $modifiedNow = 0
    for ($i = 1; $i -le 10; $i++) {
        $rel = 'mod/file{0:D2}.txt' -f $i
        if ((Get-Sha256Hex (Join-Path $ws $rel)) -ne $baseline[$rel]) { $modifiedNow++ }
    }
    Assert-True ($modifiedNow -eq 10) "10 files changed during the wrapped session (got $modifiedNow)"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $ws 'delete/delete-01.txt'))) 'delete/delete-01.txt was deleted during the wrapped session'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $ws 'delete/delete-02.txt'))) 'delete/delete-02.txt was deleted during the wrapped session'
    Assert-True (Test-Path -LiteralPath (Join-Path $ws 'new/new-01.txt')) 'new/new-01.txt was created during the wrapped session'
    Assert-True (Test-Path -LiteralPath (Join-Path $ws 'new/new-02.txt')) 'new/new-02.txt was created during the wrapped session'
    Assert-True (Test-Path -LiteralPath (Join-Path $ws 'new/nested/new-03.txt')) 'new/nested/new-03.txt was created during the wrapped session'
    $newHashes = @{
        'new/new-01.txt'        = Get-Sha256Hex (Join-Path $ws 'new/new-01.txt')
        'new/new-02.txt'        = Get-Sha256Hex (Join-Path $ws 'new/new-02.txt')
        'new/nested/new-03.txt' = Get-Sha256Hex (Join-Path $ws 'new/nested/new-03.txt')
    }

    Write-Host "`n[2/4] Checking bbox diff latest --json..."
    $diffRaw = & $bboxPath diff latest --json 2>&1
    $diffCode = $LASTEXITCODE
    Assert-True ($diffCode -eq 0) "bbox diff latest --json exited 0 (exit code $diffCode)"
    $diffText = ($diffRaw | Out-String)
    try {
        $diff = $diffText | ConvertFrom-Json
    } catch {
        throw "bbox diff did not return valid JSON: $diffText"
    }
    Assert-True ([int]$diff.stats.modified -eq 10) "diff stats.modified = 10 (got $($diff.stats.modified))"
    Assert-True ([int]$diff.stats.deleted -eq 2) "diff stats.deleted = 2 (got $($diff.stats.deleted))"
    Assert-True ([int]$diff.stats.created -eq 3) "diff stats.created = 3 (got $($diff.stats.created))"
    Assert-True (@($diff.modified | Where-Object { $_.path -eq 'mod/file01.txt' }).Count -eq 1) 'diff lists mod/file01.txt as modified'
    Assert-True (@($diff.created | Where-Object { $_.path -eq 'new/nested/new-03.txt' }).Count -eq 1) 'diff lists new/nested/new-03.txt as created'
    Assert-True (@($diff.deleted | Where-Object { $_.path -eq 'delete/delete-02.txt' }).Count -eq 1) 'diff lists delete/delete-02.txt as deleted'
    Assert-True ([string]$diff.unified -match '--- a/mod/file10\.txt') 'unified diff contains a mod/file10.txt header'

    Write-Host "`n[3/4] Running bbox rewind latest --json..."
    $rewindRaw = & $bboxPath rewind latest --json 2>&1
    $rewindCode = $LASTEXITCODE
    Assert-True ($rewindCode -eq 0) "bbox rewind latest --json exited 0 (exit code $rewindCode)"
    $rewindText = ($rewindRaw | Out-String)
    try {
        $report = $rewindText | ConvertFrom-Json
    } catch {
        throw "bbox rewind did not return valid JSON: $rewindText"
    }
    $sid = [string]$report.session_id
    Assert-True ($sid -ne '') "rewind report contains session_id ($sid)"
    Assert-True ([bool]$report.workspace_clean) 'rewind report says workspace_clean = true'
    Assert-True ([int]$report.restored -eq 10) "restored = 10 (got $($report.restored))"
    Assert-True ([int]$report.recreated -eq 2) "recreated = 2 (got $($report.recreated))"
    Assert-True ([int]$report.trashed -eq 3) "trashed = 3 (got $($report.trashed))"
    Assert-True ([int]$report.unchanged -ge 2) "unchanged >= 2 for untouched keeper files (got $($report.unchanged))"
    Assert-True ([int]$report.duration_ms -ge 0) "duration_ms >= 0 (got $($report.duration_ms))"
    Write-Host ("  rewind report: restored={0} recreated={1} trashed={2} unchanged={3} duration_ms={4}" -f $report.restored, $report.recreated, $report.trashed, $report.unchanged, $report.duration_ms)

    Write-Host "`n[4/4] Verifying bit-for-bit baseline restoration and recoverable trash..."
    foreach ($rel in $tracked) {
        $actual = Get-Sha256Hex (Join-Path $ws $rel)
        Assert-True ($actual -eq $baseline[$rel]) "$rel matches baseline SHA-256"
    }
    foreach ($rel in $newHashes.Keys) {
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $ws $rel))) "$rel was moved out of the workspace"
        $trashPath = Join-Path $bboxHome "rewound/$sid/$rel"
        Assert-True (Test-Path -LiteralPath $trashPath) "$rel archived under rewound/$sid/"
        Assert-True ((Get-Sha256Hex $trashPath) -eq $newHashes[$rel]) "trashed $rel content is intact"
    }
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $ws 'new'))) 'empty created directory new/ was removed from the workspace'
}
catch {
    $exitCode = 1
    Write-Host "`nFAIL: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    if ($null -eq $oldHome) {
        Remove-Item Env:BBOX_HOME -ErrorAction SilentlyContinue
    } else {
        $env:BBOX_HOME = $oldHome
    }
    if (-not $Keep) {
        if (Test-Path -LiteralPath $root) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ((Test-Path -LiteralPath $TempDir) -and -not (Get-ChildItem -LiteralPath $TempDir -Force -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $TempDir -Force -ErrorAction SilentlyContinue
        }
    } else {
        Write-Host "Kept artifacts under $root" -ForegroundColor Yellow
    }
}

if ($exitCode -eq 0) {
    Write-Host "`nPASS: 10 modified + 2 deleted + 3 created -> rewind restored the workspace bit-for-bit; created files recoverable." -ForegroundColor Green
}
exit $exitCode
