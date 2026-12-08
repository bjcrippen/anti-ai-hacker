<#
.SYNOPSIS
  Install AntiAIHacker.exe to a user-chosen directory and register Start Menu + Uninstall entries.

.PARAMETER InstallDir
  Destination folder. Default: $env:LOCALAPPDATA\Programs\AntiAIHacker
  (use Program Files only when running elevated).

.PARAMETER ExePath
  Built exe to copy. Default: <repo>\dist\AntiAIHacker.exe

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1
  powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1 -InstallDir "C:\Tools\AntiAIHacker"
#>

param(
    [string]$InstallDir = "",
    [string]$ExePath = "",
    [switch]$Demo
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")

if (-not $ExePath) {
    if ($Demo) {
        $ExePath = Join-Path $Root "dist\AntiAIHacker-Demo.exe"
    } else {
        $ExePath = Join-Path $Root "dist\AntiAIHacker.exe"
    }
}
if (-not (Test-Path $ExePath)) {
    throw "Executable not found: $ExePath  (build first with build_windows.ps1)"
}

$ProductName = if ($Demo) { "Anti AI Hacker Demo" } else { "Anti AI Hacker" }
$ExeName = [System.IO.Path]::GetFileName($ExePath)

if (-not $InstallDir) {
    $default = Join-Path $env:LOCALAPPDATA "Programs\AntiAIHacker"
    if ($Demo) { $default = Join-Path $env:LOCALAPPDATA "Programs\AntiAIHackerDemo" }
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
$UninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiAIHacker$(if($Demo){'Demo'} else {''})"
New-Item -Path $UninstallKey -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayName" -Value $ProductName -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayVersion" -Value "0.1.10" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "Publisher" -Value "Anti AI Hacker" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "InstallLocation" -Value $InstallDir -PropertyType String -Force | Out-Null
New-ItemProperty -Path $UninstallKey -Name "DisplayIcon" -Value $DestExe -PropertyType String -Force | Out-Null
$UninstallCmd = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSScriptRoot\uninstall.ps1`" -InstallDir `"$InstallDir`"$(if($Demo){' -Demo'})"
New-ItemProperty -Path $UninstallKey -Name "UninstallString" -Value $UninstallCmd -PropertyType String -Force | Out-Null

Write-Host ""
Write-Host "Done. Launch: $DestExe"
Write-Host "Note: Start on Login remains OFF until enabled from the tray menu."
Write-Host "Live Threat Monitor defaults ON (tray toggle); detection only — no auto-remediation."
if ($Demo) {
    Write-Host "This is the DEMO build: Live Threat Monitor + synthetic eval for lab scores."
}
