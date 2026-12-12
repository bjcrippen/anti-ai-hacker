<#
.SYNOPSIS
  CI packaging helper. Builds the PyInstaller one-file target from
  anti_ai_hacker_personal.spec and copies output under C:\dist.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_personal.ps1
#>

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root

Write-Host "Repo root: $Root"
python -m pip install -U pip
python -m pip install -r requirements-windows.txt
python -m pip install -e .

$Icon = Join-Path $Root "packaging\windows\AntiAIHacker.ico"
if (-not (Test-Path $Icon)) {
    python packaging\windows\generate_icon.py
}

Write-Host "Running PyInstaller..."
python -m PyInstaller --noconfirm --clean packaging\windows\anti_ai_hacker_personal.spec

$Exe = Join-Path $Root "dist\AntiAIHacker-Personal.exe"
if (-not (Test-Path $Exe)) {
    throw "Build failed: $Exe not found"
}

$DistDir = "C:\dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
$Published = Join-Path $DistDir "AntiAIHacker-Personal.exe"
Copy-Item -Force $Exe $Published

Write-Host "OK: $Exe"
Write-Host "Published copy: $Published"

# Wrap the PyInstaller EXE in a double-clickable Inno Setup installer.
powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "build_installer.ps1") -Flavor Personal -DistDir $DistDir
$Setup = Join-Path $DistDir "AntiAIHacker-Personal-Setup.exe"
if (-not (Test-Path $Setup)) {
    throw "Installer build failed: $Setup not found"
}
Write-Host "Installer: $Setup"
Write-Host "Install: double-click AntiAIHacker-Personal-Setup.exe (no PowerShell installer)."
