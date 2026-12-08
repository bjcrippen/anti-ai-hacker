<#
.SYNOPSIS
  Remove an Anti AI Hacker install created by install.ps1.
#>

param(
    [string]$InstallDir = "",
    [switch]$Demo
)

$ErrorActionPreference = "Stop"
$ProductName = if ($Demo) { "Anti AI Hacker Demo" } else { "Anti AI Hacker" }
$Suffix = if ($Demo) { "Demo" } else { "" }

if (-not $InstallDir) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\AntiAIHacker$Suffix"
}

$Programs = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$ShortcutPath = Join-Path $Programs "$ProductName.lnk"
if (Test-Path $ShortcutPath) { Remove-Item -Force $ShortcutPath }

# Clear auto-boot Run value if present
$RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
if (Test-Path $RunKey) {
    Remove-ItemProperty -Path $RunKey -Name "AntiAIHacker" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $RunKey -Name "AntiAIHackerDemo" -ErrorAction SilentlyContinue
}

$UninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiAIHacker$Suffix"
if (Test-Path $UninstallKey) { Remove-Item -Recurse -Force $UninstallKey }

if ($InstallDir -and (Test-Path $InstallDir)) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "Removed $InstallDir"
}

Write-Host "Uninstall complete."
