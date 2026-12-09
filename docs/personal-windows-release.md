# Personal Windows release pipeline (private / owner-only)

Every product version that ships a **public** demo Windows release also ships a
**private** personal Windows EXE from the **same commit**.

| Track | Tag | Asset | Visibility |
|-------|-----|-------|------------|
| Demo | `vX.Y.Z-demo-windows` | `AntiAIHacker-Demo.exe` | Public GitHub Release on `bjcrippen/anti-ai-hacker` |
| Personal | `vX.Y.Z-personal-windows` | `AntiAIHacker-Personal.exe` | **Private** durable release — **not** on the public Releases page |

## How it runs

1. `Build Windows Demo EXE` (`.github/workflows/build-windows-exe.yml`) builds and
   publishes the public demo tag on `main` / `workflow_dispatch`.
2. The same workflow then calls `Windows personal private release`
   (`.github/workflows/build-windows-personal.yml`) on that commit.
3. Personal publish targets the private repo in `vars.PERSONAL_RELEASE_REPO`
   (default `bjcrippen/anti-ai-hacker-personal`) using secret
   `PERSONAL_RELEASE_TOKEN`. It **refuses** to publish to `bjcrippen/anti-ai-hacker`.

Manual backfill: Actions → **Windows personal private release** → Run workflow
(on the desired ref).

## One-time owner setup

1. Create a **private** GitHub repository owned by `@bjcrippen`, e.g.
   `bjcrippen/anti-ai-hacker-personal` (empty is fine).
2. Create a classic PAT (or fine-grained token) with **Contents: Read and write**
   on that private repo only.
3. In `bjcrippen/anti-ai-hacker` → Settings → Secrets and variables → Actions:
   - Secret: `PERSONAL_RELEASE_TOKEN` = that PAT
   - Optional variable: `PERSONAL_RELEASE_REPO` = `bjcrippen/anti-ai-hacker-personal`
4. Install / grant the Cursor GitHub App on the private repo if agents need to
   verify releases there.
5. Re-run **Windows personal private release** (or the demo workflow) to publish.

Owner retrieves personal builds from the **private** repo’s Releases page (sign-in
required), e.g. `https://github.com/bjcrippen/anti-ai-hacker-personal/releases/tag/vX.Y.Z-personal-windows`
— never from the public `anti-ai-hacker` Releases list.
