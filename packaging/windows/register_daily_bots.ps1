<#
.SYNOPSIS
  Register a daily Windows Task Scheduler job for Anti AI Hacker bots.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File packaging\windows\register_daily_bots.ps1
#>

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$Python = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $Python) { $Python = (Get-Command py -ErrorAction SilentlyContinue).Source }
if (-not $Python) { throw "python not found on PATH" }

$TaskName = "AntiAIHacker\DailyBots"
$Tr = "`"$Python`" -m anti_ai_hacker.bots --once --force"
Write-Host "Creating scheduled task $TaskName"
schtasks /Create /TN $TaskName /SC DAILY /ST 03:00 /TR $Tr /F | Out-Host
Write-Host "Note: tray toggles still gate in-process loops; --force runs once from Task Scheduler."
Write-Host "Research log: `$env:LOCALAPPDATA\AntiAIHacker\logs\research.jsonl"
