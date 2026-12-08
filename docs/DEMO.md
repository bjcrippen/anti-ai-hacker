# Anti AI Hacker — Demo build

**Demonstration build.** Shows the Windows tray UI with:

1. **Live Threat Monitor** (default **ON**) — pragmatic host-signal detection
   (suspicious AI/agent processes, sensitive-dir changes, local AI ports /
   API-host cmdline markers). Detection + status surface only; no auto-remediation.
2. **Synthetic EvalMonitor** — lab scores from preloaded sample detections and
   in-process synthetic eval rounds (unchanged for demos / metrics).

It does **not** capture full packet captures or act as antivirus-scale EDR.

## What it does

- Runs in the system tray with a status window (live hit counts, synthetic
  blocked IPs from eval, recent events mixing `live_*` and eval kinds).
- Tray toggle: **Live Threat Monitor** (default ON).
- Shows a visible **DEMO MODE** banner clarifying live host signals + synthetic
  lab eval.
- Includes a **7-day trial** (see below). After expiry the tray icon stays
  visible but grayed out and non-functional except **Exit**.

## Launch (Windows)

1. Build on a Windows machine (also runs in GitHub Actions on `windows-latest`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_demo.ps1
   ```
   Output: repo `dist\AntiAIHacker-Demo.exe` **and** preferred path `C:\dist\AntiAIHacker-Demo.exe`.
2. Install (optional):
   ```powershell
   powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1 -Demo
   ```
3. Run `AntiAIHacker-Demo.exe` (from `C:\dist\`, repo `dist\`, or the install folder).

On Linux build agents: PyInstaller cannot emit a Windows PE here — use the
`Build Windows Demo EXE` GitHub Actions workflow, then download the Release asset.

## Launch (dev / any OS with deps)

```bash
pip install -r requirements-windows.txt
python -m anti_ai_hacker.win_app --demo
```

Requires a desktop session for the tray (pystray) and Tk status window.

## 7-day trial

- First launch writes `first_run_date` to local config (not resettable in the UI).
- Preferred path: `%LOCALAPPDATA%\AntiAIHackerDemo\demo_trial.json`
- Fallback: `demo_trial.json` next to the executable (or CWD in pure-dev runs).
- Before expiry: status window shows `Trial: N day(s) remaining`.
- After expiry: tray icon remains (grayed); click/status shows only
  `trial has expired, program will not run`. No monitoring or other controls
  except **Exit**.

## Safety

Synthetic eval fixtures remain non-functional lab inputs (no real exploit
payloads). Live monitoring only **observes and surfaces** host signals — it does
not kill processes, quarantine files, or block network traffic. Defender core
detection logic for the synthetic loop is unchanged by this packaging layer.
