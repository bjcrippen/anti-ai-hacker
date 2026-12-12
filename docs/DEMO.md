# Anti AI Hacker — Demo build

**Demonstration build.** Shows the Windows tray UI with:

1. **Live Threat Monitor** (default **ON**) — pragmatic host-signal detection
   (suspicious AI/agent processes, sensitive-dir changes, local AI ports /
   API-host cmdline markers). **Reactionary Status surface:** surfaces hits,
   block-first Allow/Deny on slips, and may offer quarantine/delete for
   installed payloads after confirm (+ live threat-intel cross-ref when available);
   never silent remediation.
2. **Synthetic EvalMonitor** — lab scores from preloaded sample detections and
   in-process synthetic eval rounds (unchanged for demos / metrics).

Miss / FP / FN research handoff is **install-time consent only** (approve once
or deny → local log; deny does not block install or product use).

It does **not** capture full packet captures or act as antivirus-scale EDR.

## What it does

- Runs in the system tray with a status window (live hit counts, synthetic
  blocked IPs from eval, and two glanceable threat lists — **Possible AI
  threats** / **Possible non-AI threats** — in plain language). Tap a row for
  Allow / Disallow / Report error.
- Tray toggle: **Live Threat Monitor** (default ON).
- Shows a visible **DEMO MODE** banner clarifying live host signals + synthetic
  lab eval.
- Includes a **7-day trial** (see below). After expiry the tray icon stays
  visible but grayed out and non-functional except **Exit**.

## Launch (Windows)

1. Build on a Windows machine (also runs in GitHub Actions on `windows-latest`;
   needs Inno Setup 6 — `choco install innosetup -y`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_demo.ps1
   ```
   Output:
   - `C:\dist\AntiAIHacker-Demo-Setup.exe` — **double-click installer**
     (standard Windows progress bar)
   - `C:\dist\AntiAIHacker-Demo.exe` — portable / in-app updater asset
2. Install: double-click `AntiAIHacker-Demo-Setup.exe`.
   Default folder: `%LOCALAPPDATA%\Programs\AntiAIHackerDemo\`
   (app data / consent: `%LOCALAPPDATA%\AntiAIHacker\`). Setup Finish copy
   and first frozen launch open **Status** once — the app otherwise lives in
   the **system tray** (Start Menu → Anti AI Hacker Demo → Open Status…).
   In-app updates replace the installed EXE in place (no Setup re-run).
3. Or run the portable `AntiAIHacker-Demo.exe` directly from `C:\dist\` /
   the install folder / a GitHub Release download.

On Linux build agents: PyInstaller cannot emit a Windows PE here — use the
`Build Windows Demo EXE` GitHub Actions workflow, then download the Release
**Setup.exe** asset.

## Launch (dev / any OS with deps)

```bash
pip install -r requirements-windows.txt
python -m anti_ai_hacker.win_app --demo
```

Requires a desktop session for the tray (pystray) and Tk status window.

## First-boot Windows Defender exclusion

On the first Windows launch of the frozen Demo EXE (after miss-telemetry
consent), Anti AI Hacker once adds its install folder and `AntiAIHacker-Demo.exe`
to Windows Defender `ExclusionPath` / `ExclusionProcess` (UAC elevate helper, or
a clear skip message if elevation is declined). Flag:
`%LOCALAPPDATA%\AntiAIHacker\defender_exclusion.json`. Non-Windows / dev runs
are no-ops.

## 7-day trial

- **Demo EXE only.** Personal / non-demo builds never inherit this clock and
  do not clear `demo_trial.json` (so the public demo trial stays enforced).
- First launch writes `first_run_date` to local config (not resettable in the UI).
- Preferred path: `%LOCALAPPDATA%\AntiAIHackerDemo\demo_trial.json`
- Fallback: `demo_trial.json` next to the executable (or CWD in pure-dev runs).
- Before expiry: status window shows `Trial: N day(s) remaining`.
- After expiry: tray icon remains (grayed); click/status shows only
  `trial has expired, program will not run`. No monitoring or other controls
  except **Exit**.

## App updates (online confirm gate + local mirror)

The tray checks GitHub **releases** for a newer `AntiAIHacker-Demo.exe` (releases
are cut from `main`). **Check for updates…** always shows a visible
messagebox result — including *Up to date …*, missing-asset, and check/download
failure paths — so the outcome is not buried in the Status event log when
Status is closed.

When a newer asset is found — on the daily check or via **Check for updates…**
— it cross-checks
`anti_ai_hacker.ui.local_mirror.authority_allows_remote_apply` against the local
authority mirror (`%LOCALAPPDATA%\AntiAIHacker\local_mirror\`), then applies the
**online-vs-offline** gate (`check_user_pc_online_for_confirm`, re-checked every
update run):

- **Offline / PC not reachable for interactive confirm** → update may proceed
  **without waiting** when the local mirror already **matches**. Mismatch still
  waits until the PC is online so the owner can approve.
- **Online** → verify with the user before proceeding (two dialogs):

1. Update available: *There's an update available … Would you like to update?*
2. Install and restart: *Install and restart?* (updates the installed copy
   in place — you do not need to re-run Setup)

- **Online + local match** + **Yes** on both → verify download → graceful stop →
  replace exe → relaunch.
- **Online + local mismatch / no local record** + **Yes** on the first dialog →
  counts as **explicit** approval to apply GitHub despite local authority;
  install still waits for **Yes** on *Install and restart?*. Prompt text warns
  that the local mirror is authoritative.
- **No** on either online dialog → current build unchanged; that release tag is
  remembered so scheduled checks do not re-nag until a newer tag appears
  (manual check still re-prompts).

A prior offline allow does **not** stick: the next update run re-checks
presence, and if the PC is online it requires user confirmation again. There is
**no** silent trust of GitHub `main`/releases. Fuller mirror/backup tooling is
owned by the Local mirror authority work (AAHP-45).

**Project / Cloud Agent merge gate** (separate from this tray path): Cursor
Project session (voice/Desktop/chat) counts as **online** presence;
undetectable presence and cloud-unreachable mirror **allow** merges (fall
through) rather than holding builds. See
[`docs/local-mirror-pc-online-gate.md`](local-mirror-pc-online-gate.md). Session
presence is **not** a completed `%LOCALAPPDATA%\AntiAIHacker\local_mirror\`
sync — run `packaging\windows\Sync-LocalMirror.ps1` on the owner PC.

## Safety

Synthetic eval fixtures remain non-functional lab inputs (no real exploit
payloads). Live monitoring **observes and surfaces** host signals. When an
**installed** payload candidate is found, the tray may offer **quarantine**
(recoverable move + manifest) or **delete** (permanent) — each requires its own
explicit Yes. There is **no** silent remediation and **no** network blocking in
this build. Defender core detection logic for the synthetic loop is unchanged
by this packaging layer.
