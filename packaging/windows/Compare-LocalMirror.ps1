<#
.SYNOPSIS
  Cross-reference local authority mirror vs GitHub main.

.DESCRIPTION
  Reads %LOCALAPPDATA%\AntiAIHacker\local_mirror\authority.json key_files and
  compares tracked repo digests against GitHub contents on ``main``.

  Local wins: differences are flagged as unauthorized remote alterations.
  Exit codes:
    0 = match (or approval recorded)
    2 = remote differs / untrusted - do not apply without owner approval
    3 = mirror / authority.json missing
    1 = other error

  Never prints secrets or token values. If GH_TOKEN / ANTI_AI_HACKER_GH_TOKEN
  is set, it is sent only as an Authorization header (not logged).

  Line endings: GitHub raw/contents blobs are LF. Digests must be computed on
  LF bytes. On the owner PC checkout use ``git config core.autocrlf false``
  (and preferably ``core.eol lf``) before Initialize/Compare; ``autocrlf=true``
  rewrites working-tree files to CRLF and produces false diverge vs GitHub.

  Script text uses ASCII hyphens only (no UTF-8 em-dashes) so Windows
  PowerShell 5.1 can parse the file without a UTF-8 BOM.

.PARAMETER Ref
  GitHub ref (default: main).

.PARAMETER Approve
  Record owner approval for currently pending divergent paths.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\Compare-LocalMirror.ps1
  powershell -ExecutionPolicy Bypass -File packaging\windows\Compare-LocalMirror.ps1 -Approve
#>

param(
    [string]$Ref = "main",
    [switch]$Approve
)

$ErrorActionPreference = "Stop"
$Repo = "bjcrippen/anti-ai-hacker"
if ($env:ANTI_AI_HACKER_LOCAL_MIRROR) {
    $MirrorRoot = $env:ANTI_AI_HACKER_LOCAL_MIRROR
} else {
    $MirrorRoot = Join-Path $env:LOCALAPPDATA "AntiAIHacker\local_mirror"
}
$AuthPath = Join-Path $MirrorRoot "authority.json"

if (-not (Test-Path $AuthPath)) {
    Write-Host "Local authority missing: $AuthPath"
    Write-Host "Run Initialize-LocalMirror.ps1 on this Windows PC first."
    exit 3
}

$authority = Get-Content $AuthPath -Raw | ConvertFrom-Json
$localMap = @{}
if ($authority.key_files) {
    $authority.key_files.PSObject.Properties | ForEach-Object {
        $meta = $_.Value
        if ($meta.source -eq "repo" -and $meta.sha256) {
            $localMap[$_.Name] = [string]$meta.sha256
        }
    }
}
$RepoSnap = Join-Path $MirrorRoot "repo_snapshot"
if (Test-Path $RepoSnap) {
    Get-ChildItem -Path $RepoSnap -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($RepoSnap.Length).TrimStart('\', '/').Replace('\', '/')
        $localMap[$rel] = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLowerInvariant()
    }
}

$headers = @{
    "Accept"               = "application/vnd.github+json"
    "User-Agent"           = "AntiAIHacker-LocalMirror-PS/0.1.28"
    "X-GitHub-Api-Version" = "2022-11-28"
}
$token = $env:ANTI_AI_HACKER_GH_TOKEN
if (-not $token) { $token = $env:GH_TOKEN }
if ($token) {
    $headers["Authorization"] = "Bearer $token"
}

function Get-RemoteSha256([string]$RelPath) {
    # ${RelPath} required: bare $RelPath?ref= is parsed as variable $RelPath?ref
    # under Windows PowerShell and collapses the ?ref= query string.
    $url = "https://api.github.com/repos/$Repo/contents/${RelPath}?ref=$Ref"
    try {
        $resp = Invoke-RestMethod -Uri $url -Headers $headers -Method Get
    } catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -eq 404) { return $null }
        throw
    }
    if ($resp.download_url) {
        $tmp = Join-Path $env:TEMP ("aah-mirror-" + [guid]::NewGuid().ToString("n"))
        try {
            Invoke-WebRequest -Uri $resp.download_url -Headers $headers -OutFile $tmp
            return (Get-FileHash -Algorithm SHA256 -Path $tmp).Hash.ToLowerInvariant()
        } finally {
            if (Test-Path $tmp) { Remove-Item -Force $tmp }
        }
    }
    return $null
}

$track = @(
    "anti_ai_hacker/__init__.py",
    "anti_ai_hacker/defender/rules.py",
    "anti_ai_hacker/defender/detectors.py",
    "anti_ai_hacker/ui/app_updater.py",
    "anti_ai_hacker/ui/update_progress.py",
    "anti_ai_hacker/ui/defender_exclusion.py",
    "anti_ai_hacker/ui/window_close.py",
    "anti_ai_hacker/ui/local_mirror.py",
    "anti_ai_hacker/ui/live_signatures.py",
    "anti_ai_hacker/ui/update_shutdown.py",
    "docs/RELEASE_NOTES.md",
    "packaging/windows/install.ps1",
    "packaging/windows/anti_ai_hacker_demo.iss",
    "packaging/windows/anti_ai_hacker_personal.iss",
    "packaging/windows/build_installer.ps1",
    "packaging/windows/Initialize-LocalMirror.ps1",
    "packaging/windows/Compare-LocalMirror.ps1"
)

$unauthorized = New-Object System.Collections.Generic.List[string]
$matches = 0
$localOnly = New-Object System.Collections.Generic.List[string]
$absent = New-Object System.Collections.Generic.List[string]
$fetchErrors = New-Object System.Collections.Generic.List[string]

Write-Host "Comparing local mirror vs GitHub $Ref ($Repo)"
Write-Host "  mirror_root: $MirrorRoot"

foreach ($rel in $track) {
    $localSha = $localMap[$rel]
    try {
        $remoteSha = Get-RemoteSha256 $rel
    } catch {
        # Network/API failure is inconclusive - never invent unauthorized diverge.
        $fetchErrors.Add($rel) | Out-Null
        Write-Host "  [fetch_error] $rel"
        continue
    }
    if ($localSha -and $remoteSha -and ($localSha -eq $remoteSha)) {
        $matches++
        continue
    }
    if ($localSha -and $remoteSha -and ($localSha -ne $remoteSha)) {
        $unauthorized.Add($rel) | Out-Null
        Write-Host "  [differ] $rel"
        continue
    }
    if ($localSha -and -not $remoteSha) {
        $localOnly.Add($rel) | Out-Null
        Write-Host "  [local_only] $rel"
        continue
    }
    if ($remoteSha -and -not $localSha) {
        $unauthorized.Add($rel) | Out-Null
        Write-Host "  [remote_only] $rel"
        continue
    }
    # Both absent - abstain; never invent match or diverge.
    $absent.Add($rel) | Out-Null
    Write-Host "  [absent] $rel"
}

# Positive evidence required: OK only with >=1 digest match and no diverge/fetch errors.
$evidence = "inconclusive"
$ok = $false
$message = ""
if ($localMap.Count -eq 0 -and $matches -eq 0) {
    $evidence = "uninitialized"
    $message = "Local mirror key-files empty - run Initialize-LocalMirror.ps1 on this Windows PC first."
} elseif ($fetchErrors.Count -gt 0 -and $unauthorized.Count -eq 0) {
    $evidence = "inconclusive"
    $message = "Mirror compare inconclusive: remote fetch failed for $($fetchErrors.Count) path(s). Retry - not a match or diverge."
} elseif ($unauthorized.Count -gt 0) {
    $evidence = "diverged"
    $message = "Unauthorized remote alterations vs local mirror ($($unauthorized.Count) path(s)). Local wins."
} elseif ($matches -gt 0) {
    $evidence = "positive_ok"
    $ok = $true
    $message = "Local mirror matches GitHub $Ref for tracked key paths ($matches positive digest match(es))."
} else {
    $evidence = "inconclusive"
    $message = "Mirror compare produced no positive digest matches. Absences are not a pass."
}

$now = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$authority | Add-Member -NotePropertyName last_compare -NotePropertyValue ([ordered]@{
    at                 = $now
    ok                 = $ok
    ref                = $Ref
    match_count        = $matches
    unauthorized_count = $unauthorized.Count
    fetch_error_count  = $fetchErrors.Count
    evidence           = $evidence
    message            = $message
}) -Force

if ($unauthorized.Count -gt 0) {
    $authority | Add-Member -NotePropertyName pending_remote_approval -NotePropertyValue ([ordered]@{
        ref         = $Ref
        paths       = @($unauthorized)
        detected_at = $now
    }) -Force
} elseif ($evidence -eq "positive_ok") {
    $authority.pending_remote_approval = $null
}

if ($Approve) {
    $paths = @($unauthorized)
    if ($paths.Count -eq 0 -and $authority.pending_remote_approval) {
        $paths = @($authority.pending_remote_approval.paths)
    }
    $authority | Add-Member -NotePropertyName last_user_approval -NotePropertyValue ([ordered]@{
        at    = $now
        ref   = $Ref
        paths = $paths
        note  = "owner approved remote apply (Compare-LocalMirror.ps1 -Approve)"
    }) -Force
    $authority.pending_remote_approval = $null
    Write-Host "Recorded owner approval for remote alterations."
}

($authority | ConvertTo-Json -Depth 8) | Set-Content -Path $AuthPath -Encoding UTF8

Write-Host "Matches: $($matches)  Unauthorized: $($unauthorized.Count)  Local-only: $($localOnly.Count)  Fetch-errors: $($fetchErrors.Count)  Absent: $($absent.Count)  evidence=$evidence"
if ($Approve) {
    Write-Host "OK - owner approval recorded."
    exit 0
}
if ($unauthorized.Count -gt 0) {
    Write-Host "LOCAL WINS - do not apply GitHub changes unless they match or you approve (-Approve)."
    Write-Host "Update gate: authority_allows_remote_apply (EXE assets) still requires match or explicit Yes."
    exit 2
}
if (-not $ok) {
    Write-Host "INCONCLUSIVE / uninitialized - absences and fetch errors are not a pass. Re-run Initialize then Compare on this PC."
    exit 3
}
Write-Host "OK - positive local-mirror digest matches agree with remote."
exit 0
