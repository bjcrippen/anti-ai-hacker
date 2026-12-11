<#
.SYNOPSIS
  Redirector — generic AntiAIHacker.exe is not a supported shipping flavor.

.DESCRIPTION
  Use the demo or personal builders instead:
    powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_demo.ps1
    powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_personal.ps1
#>

$ErrorActionPreference = "Stop"
Write-Error (
    "packaging/windows/build_windows.ps1 is retired. " +
    "Build with build_windows_demo.ps1 or build_windows_personal.ps1 " +
    "(demo/personal specs include always-on bots, miss telemetry, and flavor hooks)."
)
