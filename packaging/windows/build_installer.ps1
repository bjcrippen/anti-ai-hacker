<#
.SYNOPSIS
  Compile the Inno Setup script into a double-clickable Windows Setup.exe
  that wraps the already-built PyInstaller one-file EXE.

.PARAMETER Flavor
  Demo or Personal.

.PARAMETER DistDir
  Folder containing the PyInstaller EXE and where Setup.exe is written.
  Default: C:\dist (CI), with fallback to <repo>\dist.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\build_installer.ps1 -Flavor Demo
#>

param(
    [ValidateSet("Demo", "Personal")]
    [string]$Flavor = "Demo",
    [string]$DistDir = ""
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root

if (-not $DistDir) {
    if (Test-Path "C:\dist") {
        $DistDir = "C:\dist"
    } else {
        $DistDir = Join-Path $Root "dist"
    }
}
$DistDir = [System.IO.Path]::GetFullPath($DistDir)
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$ExeName = if ($Flavor -eq "Demo") { "AntiAIHacker-Demo.exe" } else { "AntiAIHacker-Personal.exe" }
$IssName = if ($Flavor -eq "Demo") { "anti_ai_hacker_demo.iss" } else { "anti_ai_hacker_personal.iss" }
$SetupName = if ($Flavor -eq "Demo") { "AntiAIHacker-Demo-Setup.exe" } else { "AntiAIHacker-Personal-Setup.exe" }

$ExePath = Join-Path $DistDir $ExeName
if (-not (Test-Path $ExePath)) {
    $RepoExe = Join-Path $Root "dist\$ExeName"
    if (Test-Path $RepoExe) {
        Copy-Item -Force $RepoExe $ExePath
    }
}
if (-not (Test-Path $ExePath)) {
    throw "Missing PyInstaller output: $ExePath (build_windows_*.ps1 first)"
}

$IsccCandidates = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
    "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe"
)
$Iscc = $IsccCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $Iscc) {
    throw "Inno Setup 6 ISCC.exe not found. Install with: choco install innosetup -y"
}

$Iss = Join-Path $PSScriptRoot $IssName
if (-not (Test-Path $Iss)) {
    throw "Missing Inno script: $Iss"
}

Write-Host "Compiling installer with: $Iscc"
Write-Host "  Script:  $Iss"
Write-Host "  DistDir: $DistDir"
Write-Host "  Source:  $ExePath"

& $Iscc "/DDistDir=$DistDir" "/DOutputDir=$DistDir" $Iss
if ($LASTEXITCODE -ne 0) {
    throw "ISCC failed with exit code $LASTEXITCODE"
}

$SetupPath = Join-Path $DistDir $SetupName
if (-not (Test-Path $SetupPath)) {
    throw "Installer output missing: $SetupPath"
}

$RepoDist = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $RepoDist | Out-Null
Copy-Item -Force $SetupPath (Join-Path $RepoDist $SetupName)

Write-Host "OK: $SetupPath"
Write-Host "Repo copy: $(Join-Path $RepoDist $SetupName)"
Write-Host "Double-click $SetupName to install (Windows progress bar; no .ps1)."
