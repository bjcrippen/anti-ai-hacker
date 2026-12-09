<#
.SYNOPSIS
  Install AntiAIHacker.exe to a user-chosen directory and register Start Menu + Uninstall entries.

.PARAMETER InstallDir
  Destination folder. Default: $env:LOCALAPPDATA\Programs\AntiAIHacker
  (use Program Files only when running elevated).

.PARAMETER ExePath
  Built exe to copy. Default: <repo>\dist\AntiAIHacker.exe

.PARAMETER Demo
  Install the demo build (AntiAIHacker-Demo.exe).

.PARAMETER Personal
  Install the personal build (AntiAIHacker-Personal.exe).

.PARAMETER Launch
  After install, start the new exe (default: on). Pass -Launch:$false to skip.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1
  powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1 -InstallDir "C:\Tools\AntiAIHacker"
  powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1 -Demo -Launch
#>

param(
    [string]$InstallDir = "",
    [string]$ExePath = "",
    [switch]$Demo,
    [switch]$Personal,
    [bool]$Launch = $true
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")

if ($Demo -and $Personal) {
    throw "Specify only one of -Demo or -Personal."
}

if (-not $ExePath) {
    if ($Demo) {
        $ExePath = Join-Path $Root "dist\AntiAIHacker-Demo.exe"
        if (-not (Test-Path $ExePath)) {
            $ExePath = "C:\dist\AntiAIHacker-Demo.exe"
        }
    } elseif ($Personal) {
        $ExePath = Join-Path $Root "dist\AntiAIHacker-Personal.exe"
        if (-not (Test-Path $ExePath)) {
            $ExePath = "C:\dist\AntiAIHacker-Personal.exe"
        }
    } else {
        $ExePath = Join-Path $Root "dist\AntiAIHacker.exe"
    }
}
if (-not (Test-Path $ExePath)) {
    throw "Executable not found: $ExePath  (build first with build_windows*.ps1)"
}

$ProductName = if ($Demo) {
    "Anti AI Hacker Demo"
} elseif ($Personal) {
    "Anti AI Hacker"
} else {
    "Anti AI Hacker"
}
$ExeName = [System.IO.Path]::GetFileName($ExePath)

if (-not $InstallDir) {
    $default = Join-Path $env:LOCALAPPDATA "Programs\AntiAIHacker"
    if ($Demo) { $default = Join-Path $env:LOCALAPPDATA "Programs\AntiAIHackerDemo" }
    if ($Personal) { $default = Join-Path $env:LOCALAPPDATA "Programs\AntiAIHackerPersonal" }
    $chosen = Read-Host "Install directory [$default]"
    if ([string]::IsNullOrWhiteSpace($chosen)) {
        $InstallDir = $default
    } else {
        $InstallDir = $chosen
    }
}

# Prefer C: paths; normalize.
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Shared graceful pre-update shutdown (demo + personal).
$StopScript = Join-Path $PSScriptRoot "Stop-AntiAIHacker.ps1"
. $StopScript
Write-Host "Stopping any running AntiAIHacker instance before install…"
$null = Stop-AntiAIHackerGracefully -WaitSec 15

$DestExe = Join-Path $InstallDir $ExeName
Copy-Item -Force $ExePath $DestExe
Write-Host "Installed: $DestExe"

# Start Menu shortcut
$Programs = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$ShortcutPath = Join-Path $Programs "$ProductName.lnk"
$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($ShortcutPath)
$sc.TargetPath = $DestExe
$sc.WorkingDirectory = $InstallDir
$sc.Description = $ProductName
$ico = Join-Path $PSScriptRoot "AntiAIHacker.ico"
if (Test-Path $ico) { $sc.IconLocation = $ico }
$sc.Save()
Write-Host "Start Menu shortcut: $ShortcutPath"

# Uninstall registration (per-user)
$UninstallSuffix = if ($Demo) { "Demo" } elseif ($Personal) { "Personal" } else { "" }
$UninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiAIHacker$UninstallSuffix"
New-Item -Path $UninstallKey -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayName" -Value $ProductName -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayVersion" -Value "0.1.18" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "Publisher" -Value "Anti AI Hacker" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "InstallLocation" -Value $InstallDir -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayIcon" -Value $DestExe -PropertyType String -Force | Out-Null
$UninstallExtra = ""
if ($Demo) { $UninstallExtra = " -Demo" }
elseif ($Personal) { $UninstallExtra = " -Personal" }
$UninstallCmd = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSScriptRoot\uninstall.ps1`" -InstallDir `"$InstallDir`"$UninstallExtra"
New-ItemProperty -Path $UninstallKey -Name "UninstallString" -Value $UninstallCmd -PropertyType String -Force | Out-Null

# Install-time miss telemetry research consent (non-blocking).
# Deny does NOT cancel install or block product use — local logging only.
$AppData = Join-Path $env:LOCALAPPDATA "AntiAIHacker"
New-Item -ItemType Directory -Force -Path $AppData | Out-Null
$ConsentPath = Join-Path $AppData "miss_consent.json"
Write-Host ""
Write-Host "=== Miss telemetry research consent (one-time) ==="
Write-Host "Miss / FP / FN reports may be sent to the research bot for analysis"
Write-Host "and detection fixes (major = out-of-cycle build; minor = 2 PM Pacific)."
Write-Host "Approve = automatic research handoff for future reports."
Write-Host "Deny = keep reports on this PC only (local log; never send)."
Write-Host "Denying does NOT block install or using Anti AI Hacker."
Write-Host ""
$consentAnswer = Read-Host "Approve miss telemetry research handoff? [Y]es / [N]o (default N)"
$decision = "denied"
if ($consentAnswer -match '^(y|yes)$') { $decision = "approved" }
$decidedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$consentJson = @"
{
  "schema_version": 1,
  "decision": "$decision",
  "decided_at": "$decidedAt",
  "prompt_version": 1,
  "source": "install.ps1"
}
"@
Set-Content -Path $ConsentPath -Value $consentJson -Encoding UTF8
Write-Host "Miss research consent: $decision  ($ConsentPath)"
if ($decision -eq "denied") {
    Write-Host "Install continues. Product use is unchanged; miss data stays local only."
}

# Owner-machine local authority mirror (Cloud Agents VM ≠ this PC).
$InitMirror = Join-Path $PSScriptRoot "Initialize-LocalMirror.ps1"
if (Test-Path $InitMirror) {
    Write-Host ""
    Write-Host "Refreshing local authority mirror (local wins vs GitHub)…"
    try {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $InitMirror
    } catch {
        Write-Host "Local mirror init skipped: $($_.Exception.Message)"
    }
    Write-Host "Mirror path: $env:LOCALAPPDATA\AntiAIHacker\local_mirror"
    Write-Host "Authority:   $env:LOCALAPPDATA\AntiAIHacker\local_mirror\authority.json"
    Write-Host "Compare later: packaging\windows\Compare-LocalMirror.ps1"
    Write-Host "Gate API: anti_ai_hacker.ui.local_mirror.authority_allows_remote_apply"
}

Write-Host ""
Write-Host "Done. Installed: $DestExe"
Write-Host "Note: Start on Login remains OFF until enabled from the tray menu."
Write-Host "Live Threat Monitor defaults ON (tray toggle). Installed-payload hits may offer quarantine/delete after confirm; never silent remediation. Local mirror on this PC is authoritative for updates."
if ($Demo) {
    Write-Host "This is the DEMO build: Live Threat Monitor + synthetic eval for lab scores (public tagged release)."
}
if ($Personal) {
    Write-Host "This is the private personal machine-locked build (not on the public releases page)."
}

if ($Launch) {
    Write-Host "Launching $DestExe …"
    Start-Process -FilePath $DestExe -WorkingDirectory $InstallDir
}
