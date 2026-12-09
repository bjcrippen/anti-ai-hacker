#Requires -Version 5.1
<#
.SYNOPSIS
  Owner-PC one-shot: checkout target SHA, Initialize + Compare local mirror.

.DESCRIPTION
  Cloud Agents / Project chat/voice/Desktop sessions cannot touch
  %LOCALAPPDATA%\AntiAIHacker\local_mirror\. Run this on the owner Windows PC
  (no self-hosted `agent worker start` required). Session presence is an
  online signal for the Project merge gate; it is not a completed sync.

.PARAMETER TargetSha
  Git commit to hard-reset main onto before seeding the mirror.
  Default: b09f3d6c42a358f63d3bf5e1570509249af2945d (post design-stack tip).
  Pass "origin/main" to sync to current remote main instead of a pinned SHA.

.PARAMETER RepoRoot
  Path to the anti-ai-hacker checkout. Defaults to repo root inferred from
  this script (../..).

.PARAMETER SkipGit
  Only Initialize + Compare; do not fetch/reset.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\Sync-LocalMirror.ps1

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\Sync-LocalMirror.ps1 -TargetSha origin/main
#>
[CmdletBinding()]
param(
    [string]$TargetSha = "b09f3d6c42a358f63d3bf5e1570509249af2945d",
    [string]$RepoRoot = "",
    [switch]$SkipGit
)

$ErrorActionPreference = "Stop"

if (-not $RepoRoot) {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
}

if (-not (Test-Path -LiteralPath $RepoRoot)) {
    Write-Error "RepoRoot not found: $RepoRoot"
    exit 3
}

Push-Location $RepoRoot
try {
    Write-Host "=== Sync-LocalMirror (owner PC only) ==="
    Write-Host "RepoRoot: $RepoRoot"
    Write-Host "TargetSha: $TargetSha"
    Write-Host "Mirror: $env:LOCALAPPDATA\AntiAIHacker\local_mirror\"
    Write-Host ""

    if (-not $env:LOCALAPPDATA) {
        Write-Error "LOCALAPPDATA unset - this script must run on the owner Windows PC."
        exit 3
    }

    if (-not $SkipGit) {
        Write-Host ">> git fetch origin"
        git fetch origin
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host ">> git checkout main"
        git checkout main
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        if ($TargetSha -eq "origin/main" -or $TargetSha -eq "main") {
            Write-Host ">> git pull origin main"
            git pull origin main
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        else {
            Write-Host ">> git reset --hard $TargetSha"
            git reset --hard $TargetSha
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }

        $head = (git rev-parse HEAD).Trim()
        Write-Host "HEAD: $head"
    }

    $init = Join-Path $PSScriptRoot "Initialize-LocalMirror.ps1"
    $compare = Join-Path $PSScriptRoot "Compare-LocalMirror.ps1"

    Write-Host ">> Initialize-LocalMirror.ps1"
    & powershell -ExecutionPolicy Bypass -File $init
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host ">> Compare-LocalMirror.ps1"
    & powershell -ExecutionPolicy Bypass -File $compare
    $compareExit = $LASTEXITCODE
    # Brace-delimit variable: bare "$compareExit (" is a PowerShell parse error.
    Write-Host "Compare exit: ${compareExit} (0=positive_ok, 2=diverged, 3=inconclusive)"
    exit $compareExit
}
finally {
    Pop-Location
}
