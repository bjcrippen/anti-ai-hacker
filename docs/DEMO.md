# Anti AI Hacker — Demo build

**Demonstration only.** This build shows the Windows tray UI and synthetic
defense evaluation loop. It does **not** monitor real hosts, capture live
network traffic, or run attacks.

## What it does

- Runs in the system tray with a status window (detection counts, synthetic
  blocked IPs, recent events).
- Uses **synthetic traffic only** (preloaded sample detections + optional
  in-process eval rounds).
- Shows a visible **DEMO MODE** banner.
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

Synthetic fixtures only. No real exploit payloads, malware, or unauthorized
access tooling. Defender core detection logic is unchanged by this packaging
layer.
