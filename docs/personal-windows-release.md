# Personal Windows release (on-demand)

| Track | When | Tag / asset | Visibility |
|-------|------|-------------|------------|
| Demo | Automatic on qualifying `main` push / dispatch | `vX.Y.Z-demo-windows` / `AntiAIHacker-Demo-Setup.exe` (+ raw `AntiAIHacker-Demo.exe` for updater) | Public Releases on `bjcrippen/anti-ai-hacker` |
| Personal | **Only when the owner explicitly asks** | `AntiAIHacker-Personal-Setup.exe` (+ raw Personal EXE) CI artifact | Not on the public Releases page |

Personal is **not** built in tandem with every demo release.

## Trial isolation (personal vs demo)

- The **7-day demo trial** applies only to `AntiAIHacker-Demo.exe` /
  `ANTI_AI_HACKER_DEMO=1`. Clock file:
  `%LOCALAPPDATA%\AntiAIHackerDemo\demo_trial.json`.
- **Personal does not inherit** that clock: it never reads or rewrites
  `demo_trial.json`, so an expired demo trial cannot gate the private EXE.
- Personal also **does not clear** the demo clock (public demo trial stays
  enforced when you run the demo EXE again).
- If a same-version demo tray is already running, launching personal replaces
  that demo instance so the private build can start.

## How to run (on-demand)

1. Actions → **Windows personal private release** → **Run workflow** (`workflow_dispatch`) on the desired ref (usually `main`).
2. The workflow runs **Personal release smoke** first (`tools.release_smoke --personal`); build is gated on that job.
3. Download the `AntiAIHacker-Personal-windows` artifact from that run (7-day Actions retention).
   Double-click `AntiAIHacker-Personal-Setup.exe` (Inno Setup progress bar).
   Default install folder: `%LOCALAPPDATA%\Programs\AntiAIHackerPersonal\`.
4. Do **not** publish personal builds to the public `bjcrippen/anti-ai-hacker` Releases page.

Optional: Actions → **Release smoke** → Run workflow with `include_personal` to smoke Personal without building the EXE. See `docs/release-smoke.md`.

## Deferred (do not set up unless owner asks)

Private durable GitHub release (`vX.Y.Z-personal-windows` on a private repo via
`PERSONAL_RELEASE_TOKEN` / `PERSONAL_RELEASE_REPO`) is **deferred**. The workflow
skips that step when the secret is unset. Do not create the private repo or token
as part of normal demo shipping.
