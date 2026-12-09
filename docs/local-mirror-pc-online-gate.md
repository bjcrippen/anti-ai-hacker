# Local-mirror + PC-online Project merge gate

Coordination surface for **Cloud / Project agents** merging PRs and triggering
demo builds. Separate from the Windows tray updater
(`check_user_pc_online_for_confirm` / `ANTI_AI_HACKER_USER_PC_ONLINE`).

Code: `anti_ai_hacker.bots.pc_online_gate`  
Mirror probe: `anti_ai_hacker.ui.local_mirror.mirror_probe_evidence`  
Owner PC sync: `packaging/windows/Sync-LocalMirror.ps1`

## Presence signals

| Signal | Vote |
|--------|------|
| Live Project voice / Desktop / coordinator chat session | **online** |
| Explicit owner “I’m online / at the PC” | **online** |
| Recent Desktop-sourced agent (`source=desktop`) | **online** |
| Connected self-hosted worker (`totalCount>0`) | **online** |
| Empty `list-self-hosted-workers` | **abstain** (never offline) |
| `privateWorkerId=null` on cloud agents | **abstain** |
| Cloud env `ANTI_AI_HACKER_USER_PC_ONLINE` | **ignore** |
| Explicit “asleep / offline” or fresh offline heartbeat | **offline** |

**Allow-on-undetectable:** if presence cannot be detected → **allow** merges/builds.
Absence never holds CI-green merges.

## Mirror probe (Project merge gate)

| Probe | Merge gate |
|-------|------------|
| `vote=pass` (`positive_ok`) | allow |
| `vote=fail` (`diverged`) | **block** until owner approve / PC re-seed |
| `vote=abstain` / `unavailable` / inconclusive | **allow** (fall through) |

Cloud Agents do **not** have `%LOCALAPPDATA%\AntiAIHacker\local_mirror\`.
Path absence abstains — it is not a sync result.

## Honesty: session ≠ mirror sync

A Cursor Project session (voice/Desktop/chat) is valid **local presence** for
the online gate. It does **not** mean Initialize/Compare ran on the PC.
Project agents that “own” mirror sync without a self-hosted worker must:

1. Probe with `python -m anti_ai_hacker.bots.pc_online_gate --probe --session --desktop-agent --json`
2. If `mirror_sync_possible_here=false`, report sync **blocked** and hand the owner:

```powershell
cd <path-to-anti-ai-hacker>
powershell -ExecutionPolicy Bypass -File packaging\windows\Sync-LocalMirror.ps1 -TargetSha b09f3d6c42a358f63d3bf5e1570509249af2945d
# or: -TargetSha origin/main
```

3. Never claim mirror sync completed unless Compare on a PC path returned `positive_ok`.

## Line endings (owner PC)

GitHub contents/raw blobs are **LF**. Compare digests the working-tree /
mirror bytes, so a Windows checkout with `core.autocrlf=true` (CRLF) will
false-diverge against GitHub even when content matches.

Before Initialize/Compare on the owner PC:

```powershell
git config core.autocrlf false
git config core.eol lf
git checkout --force HEAD   # or reset --hard <tip> then re-Initialize
```

## CLI

```bash
PYTHONPATH=. python -m anti_ai_hacker.bots.pc_online_gate --probe --session --desktop-agent --json
PYTHONPATH=. python -m anti_ai_hacker.bots.pc_online_gate --checklist
PYTHONPATH=. python -m anti_ai_hacker.ui.local_mirror --probe --json
```
