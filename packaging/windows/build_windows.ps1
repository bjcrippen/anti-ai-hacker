<#
.SYNOPSIS
  Build AntiAIHacker.exe (one-file, windowed) with PyInstaller.

.DESCRIPTION
  Run on a Windows machine with Python 3.10+:
    powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows.ps1

  Output: dist\AntiAIHacker.exe
#>

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root

Write-Host "Repo root: $Root"
Write-Host "Installing Windows packaging deps..."
python -m pip install -U pip
python -m pip install -r requirements-windows.txt
python -m pip install -e .

$Icon = Join-Path $Root "packaging\windows\AntiAIHacker.ico"
if (-not (Test-Path $Icon)) {
    Write-Host "Generating tray/installer icon..."
    python packaging\windows\generate_icon.py
}

Write-Host "Running PyInstaller..."
python -m PyInstaller --noconfirm --clean packaging\windows\anti_ai_hacker.spec

$Exe = Join-Path $Root "dist\AntiAIHacker.exe"
if (-not (Test-Path $Exe)) {
    throw "Build failed: $Exe not found"
}
Write-Host "OK: $Exe"
Write-Host "Next: powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1"
Write-Host "Demo build: powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_demo.ps1"
