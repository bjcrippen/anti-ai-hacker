<#
.SYNOPSIS
  Build AntiAIHacker-Demo.exe (one-file, windowed, demo defaults + 7-day trial).
  Copies the result to C:\dist\AntiAIHacker-Demo.exe when running on Windows.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_demo.ps1
#>

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root

Write-Host "Repo root: $Root"
python -m pip install -U pip
python -m pip install -r requirements-windows.txt
python -m pip install -e .

$Icon = Join-Path $Root "packaging\windows\AntiAIHacker.ico"
$Png = Join-Path $Root "packaging\windows\defended-by-ai-icon.png"
if (-not (Test-Path $Icon) -or -not (Test-Path $Png)) {
    Write-Host "Generating Defended-by-AI icon..."
    python packaging\windows\generate_icon.py
}

Write-Host "Running PyInstaller (demo)..."
python -m PyInstaller --noconfirm --clean packaging\windows\anti_ai_hacker_demo.spec

$Exe = Join-Path $Root "dist\AntiAIHacker-Demo.exe"
if (-not (Test-Path $Exe)) {
    throw "Build failed: $Exe not found"
}

# Preferred Windows publish path
$DistDir = "C:\dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
$Published = Join-Path $DistDir "AntiAIHacker-Demo.exe"
Copy-Item -Force $Exe $Published

Write-Host "OK: $Exe"
Write-Host "Published copy: $Published"

# Wrap the PyInstaller EXE in a double-clickable Inno Setup installer.
powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "build_installer.ps1") -Flavor Demo -DistDir $DistDir
$Setup = Join-Path $DistDir "AntiAIHacker-Demo-Setup.exe"
if (-not (Test-Path $Setup)) {
    throw "Installer build failed: $Setup not found"
}
Write-Host "Installer: $Setup"
Write-Host "Install: double-click AntiAIHacker-Demo-Setup.exe (no PowerShell installer)."
Write-Host "See docs\DEMO.md"
