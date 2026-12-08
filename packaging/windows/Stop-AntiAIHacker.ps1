<#
.SYNOPSIS
  Gracefully stop running AntiAIHacker processes before an install/update.

.DESCRIPTION
  Shared by install.ps1 (demo + personal/standard). Mirrors the Python
  anti_ai_hacker.ui.update_shutdown protocol:

  1) Detect AntiAIHacker / AntiAIHacker-Demo / AntiAIHacker-Personal processes
  2) Write shutdown_requested.json under %LOCALAPPDATA%\AntiAIHacker and
     AntiAIHackerDemo so a live tray can save state and quit
  3) Wait, then force-stop leftovers
  4) Optionally launch an exe afterward (caller usually does that)

.PARAMETER GracefulWaitSec
  Seconds to wait for graceful exit before taskkill. Default 15.

.PARAMETER SkipForce
  If set, do not taskkill after the wait.
#>

param(
    [int]$GracefulWaitSec = 15,
    [switch]$SkipForce
)

$ErrorActionPreference = "Stop"

function Get-AntiAIHackerProcesses {
    $want = @(
        "AntiAIHacker",
        "AntiAIHacker-Demo",
        "AntiAIHacker-Personal"
    )
    Get-Process -Name $want -ErrorAction SilentlyContinue
}

function Write-ShutdownSignals {
    param([string]$Reason = "pre-update-install")

    $roots = @()
    if ($env:LOCALAPPDATA) {
        $roots += (Join-Path $env:LOCALAPPDATA "AntiAIHacker")
        $roots += (Join-Path $env:LOCALAPPDATA "AntiAIHackerDemo")
    }
    $payload = @{
        reason           = $Reason
        requested_at     = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        requested_by_pid = $PID
        version          = "install-script"
        source           = "Stop-AntiAIHacker.ps1"
    } | ConvertTo-Json

    $written = @()
    foreach ($root in $roots) {
        $updates = Join-Path $root "updates"
        New-Item -ItemType Directory -Force -Path $updates | Out-Null
        $signal = Join-Path $updates "shutdown_requested.json"
        Set-Content -Path $signal -Value $payload -Encoding UTF8
        $state = Join-Path $updates "pre_update_state.json"
        $statePayload = @{
            saved_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            source   = "Stop-AntiAIHacker.ps1"
            reason   = $Reason
        } | ConvertTo-Json
        Set-Content -Path $state -Value $statePayload -Encoding UTF8
        $written += $signal
    }
    return $written
}

function Stop-AntiAIHackerGracefully {
    param(
        [int]$WaitSec = 15,
        [switch]$NoForce
    )

    $procs = @(Get-AntiAIHackerProcesses)
    if ($procs.Count -eq 0) {
        Write-Host "No running AntiAIHacker process detected."
        [void](Write-ShutdownSignals -Reason "pre-update-install")
        return @{ Detected = @(); Remaining = @(); Forced = $false }
    }

    $ids = @($procs | ForEach-Object { $_.Id })
    Write-Host ("Detected AntiAIHacker PID(s): " + ($ids -join ", "))
    [void](Write-ShutdownSignals -Reason "pre-update-install")
    Write-Host "Wrote graceful shutdown signal(s); waiting up to ${WaitSec}s…"

    $deadline = (Get-Date).AddSeconds($WaitSec)
    while ((Get-Date) -lt $deadline) {
        $alive = @(Get-AntiAIHackerProcesses)
        if ($alive.Count -eq 0) {
            Write-Host "All AntiAIHacker processes exited gracefully."
            return @{ Detected = $ids; Remaining = @(); Forced = $false }
        }
        Start-Sleep -Milliseconds 400
    }

    $remaining = @(Get-AntiAIHackerProcesses)
    if ($remaining.Count -eq 0) {
        return @{ Detected = $ids; Remaining = @(); Forced = $false }
    }

    if ($NoForce) {
        Write-Warning ("Still running after wait: " + (($remaining | ForEach-Object { $_.Id }) -join ", "))
        return @{ Detected = $ids; Remaining = @($remaining | ForEach-Object { $_.Id }); Forced = $false }
    }

    Write-Host "Force-stopping remaining AntiAIHacker process(es)…"
    foreach ($p in $remaining) {
        try {
            Stop-Process -Id $p.Id -Force -ErrorAction Stop
        } catch {
            Write-Warning "Could not stop PID $($p.Id): $_"
        }
    }
    Start-Sleep -Milliseconds 500
    $left = @(Get-AntiAIHackerProcesses | ForEach-Object { $_.Id })
    if ($left.Count -gt 0) {
        Write-Warning ("Still running: " + ($left -join ", "))
    } else {
        Write-Host "Force-stop complete."
    }
    return @{ Detected = $ids; Remaining = $left; Forced = $true }
}

# When executed directly (not dot-sourced), run the stop sequence.
if ($MyInvocation.InvocationName -ne '.' -and $MyInvocation.Line -notmatch '^\s*\.') {
    $null = Stop-AntiAIHackerGracefully -WaitSec $GracefulWaitSec -NoForce:$SkipForce
}
