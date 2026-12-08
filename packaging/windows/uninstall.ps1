<#
.SYNOPSIS
  Remove an Anti AI Hacker install created by install.ps1.
#>

param(
    [string]$InstallDir = "",
    [switch]$Demo,
    [switch]$Personal
)

$ErrorActionPreference = "Stop"
if ($Demo -and $Personal) {
    throw "Specify only one of -Demo or -Personal."
}

$ProductName = if ($Demo) { "Anti AI Hacker Demo" } else { "Anti AI Hacker" }
$Suffix = if ($Demo) { "Demo" } elseif ($Personal) { "Personal" } else { "" }

if (-not $InstallDir) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\AntiAIHacker$Suffix"
}

# Stop running instances before deleting files (shared with install).
$StopScript = Join-Path $PSScriptRoot "Stop-AntiAIHacker.ps1"
if (Test-Path $StopScript) {
    . $StopScript
    $null = Stop-AntiAIHackerGracefully -WaitSec 10
}

$Programs = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$ShortcutPath = Join-Path $Programs "$ProductName.lnk"
if (Test-Path $ShortcutPath) { Remove-Item -Force $ShortcutPath }

# Clear auto-boot Run value if present
$RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
if (Test-Path $RunKey) {
    Remove-ItemProperty -Path $RunKey -Name "AntiAIHacker" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $RunKey -Name "AntiAIHackerDemo" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $RunKey -Name "AntiAIHackerPersonal" -ErrorAction SilentlyContinue
}

$UninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiAIHacker$Suffix"
if (Test-Path $UninstallKey) { Remove-Item -Recurse -Force $UninstallKey }

if ($InstallDir -and (Test-Path $InstallDir)) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "Removed $InstallDir"
}

Write-Host "Uninstall complete."
