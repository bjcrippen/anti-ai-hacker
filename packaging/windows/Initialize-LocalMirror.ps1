<#
.SYNOPSIS
  Initialize / refresh the owner-machine local authority mirror.

.DESCRIPTION
  Cloud Agents VMs are NOT the user's PC. Run this on the Windows machine that
  owns Anti AI Hacker. Creates / refreshes:

    %LOCALAPPDATA%\AntiAIHacker\local_mirror\
      authority.json          (assets + key_files digests; local wins)
      repo_snapshot\...
      runtime_snapshot\...
      dist_index\*.sha256     (digests for C:\dist EXEs when present)

  Override root with env ANTI_AI_HACKER_LOCAL_MIRROR.
  Never prints secrets. Optional GH token env vars are unused here (compare only).

.PARAMETER RepoRoot
  Path to a local git checkout. Default: repo containing this script.

.PARAMETER DistDir
  Optional EXE cache (default C:\dist when it exists).

.PARAMETER ProductTag
  Tag recorded for dist EXE assets (default v0.1.12).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\Initialize-LocalMirror.ps1
#>

param(
    [string]$RepoRoot = "",
    [string]$DistDir = "",
    [string]$ProductTag = "v0.1.28"
)

$ErrorActionPreference = "Stop"

if (-not $RepoRoot) {
    $RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
} else {
    $RepoRoot = Resolve-Path $RepoRoot
}

if ($env:ANTI_AI_HACKER_LOCAL_MIRROR) {
    $MirrorRoot = $env:ANTI_AI_HACKER_LOCAL_MIRROR
} else {
    $MirrorRoot = Join-Path $env:LOCALAPPDATA "AntiAIHacker\local_mirror"
}
$AppData = Join-Path $env:LOCALAPPDATA "AntiAIHacker"
$RepoSnap = Join-Path $MirrorRoot "repo_snapshot"
$RuntimeSnap = Join-Path $MirrorRoot "runtime_snapshot"
$DistIndex = Join-Path $MirrorRoot "dist_index"

New-Item -ItemType Directory -Force -Path $RepoSnap, $RuntimeSnap, $DistIndex | Out-Null

$KeyRepoPaths = @(
    "anti_ai_hacker\__init__.py",
    "anti_ai_hacker\defender\rules.py",
    "anti_ai_hacker\defender\detectors.py",
    "anti_ai_hacker\ui\app_updater.py",
    "anti_ai_hacker\ui\update_progress.py",
    "anti_ai_hacker\ui\defender_exclusion.py",
    "anti_ai_hacker\ui\window_close.py",
    "anti_ai_hacker\ui\local_mirror.py",
    "anti_ai_hacker\ui\live_signatures.py",
    "anti_ai_hacker\ui\update_shutdown.py",
    "docs\RELEASE_NOTES.md",
    "packaging\windows\install.ps1",
    "packaging\windows\anti_ai_hacker_demo.iss",
    "packaging\windows\anti_ai_hacker_personal.iss",
    "packaging\windows\build_installer.ps1",
    "packaging\windows\Initialize-LocalMirror.ps1",
    "packaging\windows\Compare-LocalMirror.ps1"
)

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

function Test-SecretLookingName([string]$Name) {
    return $Name -match '(?i)(secret|token|passwd|password|credential|private.?key|\.pem|\.pfx|api[_-]?key|\.env)'
}

$keyFiles = [ordered]@{}
$assets = [ordered]@{}

foreach ($rel in $KeyRepoPaths) {
    if (Test-SecretLookingName $rel) { continue }
    $src = Join-Path $RepoRoot $rel
    if (-not (Test-Path $src)) { continue }
    $dest = Join-Path $RepoSnap $rel
    New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent) | Out-Null
    Copy-Item -Force $src $dest
    $posix = ($rel -replace '\\', '/')
    $keyFiles[$posix] = [ordered]@{
        sha256 = (Get-Sha256Hex $dest)
        size   = (Get-Item $dest).Length
        source = "repo"
    }
}

$RuntimeKeys = @(
    "rule_overrides.json",
    "live_monitor.json",
    "bot_toggles.json",
    "app_update_state.json",
    "miss_consent.json",
    "guided_setup.json",
    "defender_exclusion.json"
)
foreach ($rel in $RuntimeKeys) {
    if (Test-SecretLookingName $rel) { continue }
    $src = Join-Path $AppData $rel
    if (-not (Test-Path $src)) { continue }
    $dest = Join-Path $RuntimeSnap $rel
    Copy-Item -Force $src $dest
    $key = "runtime/" + ($rel -replace '\\', '/')
    $keyFiles[$key] = [ordered]@{
        sha256 = (Get-Sha256Hex $dest)
        size   = (Get-Item $dest).Length
        source = "runtime"
    }
}

$Dyn = Join-Path $AppData "dynamic_patterns"
if (Test-Path $Dyn) {
    Get-ChildItem -Path $Dyn -Recurse -File | ForEach-Object {
        if (Test-SecretLookingName $_.Name) { return }
        $rel = $_.FullName.Substring($Dyn.Length).TrimStart('\', '/')
        $dest = Join-Path (Join-Path $RuntimeSnap "dynamic_patterns") $rel
        New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent) | Out-Null
        Copy-Item -Force $_.FullName $dest
        $key = "runtime/dynamic_patterns/" + ($rel -replace '\\', '/')
        $keyFiles[$key] = [ordered]@{
            sha256 = (Get-Sha256Hex $dest)
            size   = $_.Length
            source = "runtime"
        }
    }
}

if (-not $DistDir) {
    if (Test-Path "C:\dist") { $DistDir = "C:\dist" }
}
if ($DistDir -and (Test-Path $DistDir)) {
    $epoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    foreach ($name in @("AntiAIHacker-Demo.exe", "AntiAIHacker-Personal.exe", "AntiAIHacker.exe")) {
        $src = Join-Path $DistDir $name
        if (-not (Test-Path $src)) { continue }
        $digest = Get-Sha256Hex $src
        Set-Content -Path (Join-Path $DistIndex "$name.sha256") -Value $digest -Encoding ascii
        $assets[$name] = [ordered]@{
            tag            = $ProductTag
            digest         = $digest
            size           = (Get-Item $src).Length
            source         = "dist-cache"
            recorded_epoch = $epoch
        }
    }
}

$authPath = Join-Path $MirrorRoot "authority.json"
$prevAssets = @{}
$prevApproval = $null
$prevPending = $null
if (Test-Path $authPath) {
    try {
        $prev = Get-Content $authPath -Raw | ConvertFrom-Json
        if ($prev.assets) {
            $prev.assets.PSObject.Properties | ForEach-Object {
                if (-not $assets.Contains($_.Name)) {
                    $assets[$_.Name] = $_.Value
                }
            }
        }
        $prevApproval = $prev.last_user_approval
        $prevPending = $prev.pending_remote_approval
    } catch { }
}

$authority = [ordered]@{
    schema                  = 1
    authoritative           = "local"
    assets                  = $assets
    key_files               = $keyFiles
    updated_epoch           = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    notes                   = "Local machine copy is authoritative. GitHub is cross-checked only; remote changes require match or owner approval before apply."
    product_version         = "0.1.28"
    mirror_root             = $MirrorRoot
    dist_cache_hint         = "C:\dist"
    github_repo             = "bjcrippen/anti-ai-hacker"
    default_ref             = "main"
    last_user_approval      = $prevApproval
    pending_remote_approval = $prevPending
}
($authority | ConvertTo-Json -Depth 8) | Set-Content -Path $authPath -Encoding UTF8

Write-Host "Local authority mirror refreshed."
Write-Host "  mirror_root: $MirrorRoot"
Write-Host "  key_files:   $($keyFiles.Count)"
Write-Host "  assets:      $($assets.Count)"
Write-Host "  authority:   $authPath"
Write-Host "Gate API: anti_ai_hacker.ui.local_mirror.authority_allows_remote_apply"
Write-Host "Next: Compare-LocalMirror.ps1 (flags GitHub main drift; local wins)."
