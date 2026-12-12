<#
.SYNOPSIS
  DEPRECATED — do not use as the product installer.

  The supported installer is the Inno Setup EXE:
    AntiAIHacker-Demo-Setup.exe
    AntiAIHacker-Personal-Setup.exe

  Build those with packaging\windows\build_windows_demo.ps1 /
  build_windows_personal.ps1 (which call build_installer.ps1).

  This script remains only as a thin developer fallback that copies an
  already-built EXE into the same default folders the Setup.exe uses.
  End users must never be pointed here (double-click .ps1 opens as text
  when file association is wrong).

.PARAMETER InstallDir
  Destination folder. Default matches Setup.exe:
    Demo     → %LOCALAPPDATA%\Programs\AntiAIHackerDemo
    Personal → %LOCALAPPDATA%\Programs\AntiAIHackerPersonal

.PARAMETER ExePath
  Built exe to copy.

.PARAMETER Demo
  Install the demo build (AntiAIHacker-Demo.exe).

.PARAMETER Personal
  Install the personal build (AntiAIHacker-Personal.exe).

.PARAMETER Launch
  After copy, start the exe (default: on).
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

Write-Warning @"
install.ps1 is DEPRECATED.
Use AntiAIHacker-Demo-Setup.exe or AntiAIHacker-Personal-Setup.exe instead
(double-click; Windows progress bar; no PowerShell association required).
This script only copies a prebuilt EXE for developer recovery.
"@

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
        throw "Specify -Demo or -Personal (or pass -ExePath). Prefer the Setup.exe installer."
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
    $InstallDir = $default
}

$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$StopScript = Join-Path $PSScriptRoot "Stop-AntiAIHacker.ps1"
. $StopScript
Write-Host "Stopping any running AntiAIHacker instance before copy…"
$null = Stop-AntiAIHackerGracefully -WaitSec 15

$DestExe = Join-Path $InstallDir $ExeName
Copy-Item -Force $ExePath $DestExe
Write-Host "Copied: $DestExe"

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

# Keep DisplayVersion in sync for tools.check_version_sync (legacy uninstall key).
$UninstallSuffix = if ($Demo) { "Demo" } elseif ($Personal) { "Personal" } else { "" }
$UninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiAIHacker$UninstallSuffix"
New-Item -Path $UninstallKey -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayName" -Value $ProductName -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayVersion" -Value "0.1.28" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "Publisher" -Value "Anti AI Hacker" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "InstallLocation" -Value $InstallDir -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayIcon" -Value $DestExe -PropertyType String -Force | Out-Null
$UninstallExtra = ""
if ($Demo) { $UninstallExtra = " -Demo" }
elseif ($Personal) { $UninstallExtra = " -Personal" }
$UninstallCmd = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSScriptRoot\uninstall.ps1`" -InstallDir `"$InstallDir`"$UninstallExtra"
New-ItemProperty -Path $UninstallKey -Name "UninstallString" -Value $UninstallCmd -PropertyType String -Force | Out-Null

# Miss consent defaults to deny here; Setup.exe is the supported consent UI.
$AppData = Join-Path $env:LOCALAPPDATA "AntiAIHacker"
New-Item -ItemType Directory -Force -Path $AppData | Out-Null
$ConsentPath = Join-Path $AppData "miss_consent.json"
if (-not (Test-Path $ConsentPath)) {
    $decidedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $consentJson = @"
{
  "schema_version": 1,
  "decision": "denied",
  "decided_at": "$decidedAt",
  "prompt_version": 2,
  "source": "install.ps1-deprecated"
}
"@
    Set-Content -Path $ConsentPath -Value $consentJson -Encoding UTF8
    Write-Host "Miss research consent defaulted to denied ($ConsentPath)."
    Write-Host "Prefer AntiAIHacker-*-Setup.exe for the install-time consent page (2 PM Pacific schedule; quarantine/delete after confirm)."
}

Write-Host ""
Write-Host "Done (dev fallback copy). Installed: $DestExe"
Write-Host "Preferred path: build + double-click AntiAIHacker-*-Setup.exe."
Write-Host "Live Threat Monitor defaults ON. Reactionary Status: quarantine/delete after confirm; never silent remediation."

if ($Launch) {
    Write-Host "Launching $DestExe …"
    Start-Process -FilePath $DestExe -WorkingDirectory $InstallDir
}
