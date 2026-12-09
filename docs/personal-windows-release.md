# Personal Windows release (on-demand)

| Track | When | Tag / asset | Visibility |
|-------|------|-------------|------------|
| Demo | Automatic on qualifying `main` push / dispatch | `vX.Y.Z-demo-windows` / `AntiAIHacker-Demo.exe` | Public Releases on `bjcrippen/anti-ai-hacker` |
| Personal | **Only when the owner explicitly asks** | `AntiAIHacker-Personal.exe` (CI artifact) | Not on the public Releases page |

Personal is **not** built in tandem with every demo release.

## How to run (on-demand)

1. Actions → **Windows personal private release** → **Run workflow** (`workflow_dispatch`) on the desired ref (usually `main`).
2. The workflow runs **Personal release smoke** first (`tools.release_smoke --personal`); build is gated on that job.
3. Download the `AntiAIHacker-Personal-windows` artifact from that run (7-day Actions retention).
4. Do **not** publish personal builds to the public `bjcrippen/anti-ai-hacker` Releases page.

Optional: Actions → **Release smoke** → Run workflow with `include_personal` to smoke Personal without building the EXE. See `docs/release-smoke.md`.

## Deferred (do not set up unless owner asks)

Private durable GitHub release (`vX.Y.Z-personal-windows` on a private repo via
`PERSONAL_RELEASE_TOKEN` / `PERSONAL_RELEASE_REPO`) is **deferred**. The workflow
skips that step when the secret is unset. Do not create the private repo or token
as part of normal demo shipping.
