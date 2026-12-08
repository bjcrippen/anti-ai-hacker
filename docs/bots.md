# Research & auto-update bots

Synthetic patterns only. No real exploits or live-system attacks.

Community GitHub Q&A / intel routing (separate Agent SDK project): see
[`docs/community-intel-responder.md`](community-intel-responder.md) and
`community-intel-responder/`.

Optional xAI Grok intelligence (CIR replies, daytime research enrichment, miss
analysis): [`docs/grok-api.md`](grok-api.md) — secret **`XAI_API_KEY`** only.

Research and auto-update bots are **always on** when the tray app (or
`python -m anti_ai_hacker.bots --loop`) is running. There are no tray toggles
and no optional X / Twitter posting.

## Research Bot (daily)

- **Schedule:** in-process 24h loop while the tray/loop is active; optional Windows Task Scheduler via `packaging/windows/register_daily_bots.ps1`.
- **Research log:** `%LOCALAPPDATA%\AntiAIHacker\logs\research.jsonl`  
  (Linux/macOS: `~/.anti_ai_hacker/logs/research.jsonl`)
- Each run logs either `new_pattern_added: false` or a new synthetic stand-in + proposal draft.
- With `XAI_API_KEY`, `--research-once` may attach a `grok_analysis` enrichment (markers only). Use `--no-grok` to skip. Free-text: `--analyze-intel "..."`.

### Miss / FP / FN telemetry (user-labeled; install-time consent)

- **Not** passive phone-home. Users mark FP/FN on live events or report a miss from Status / tray.
- **Install-time consent** (`miss_consent.json`): Approve → research-eligible automatically (no per-miss prompts). **Deny → local log only; does not block install or product use.**
- **Log:** `%LOCALAPPDATA%\AntiAIHacker\logs\miss_telemetry.jsonl`  
  (Linux/macOS: `~/.anti_ai_hacker/logs/miss_telemetry.jsonl`)
- Rows include `research_eligible`, `severity` (`major`|`minor`), and `build_track` (`immediate_out_of_cycle`|`daily_5pm`).
- `--export-miss-telemetry` exports only research-eligible pending rows.
- `--analyze-miss-telemetry` runs optional Grok analysis on those approved pending rows (advisory; viability still required before build/auto-merge).

```bash
python -m anti_ai_hacker.bots --research-once
python -m anti_ai_hacker.bots --print-paths
python -m anti_ai_hacker.bots --export-miss-telemetry
python -m anti_ai_hacker.bots --analyze-miss-telemetry
```

## Auto-Update Bot

- Always runs with the research bot (not independently toggled).
- Chains off research log rows with `new_pattern_added: true` and `processed_by_update: false`.
- Applies proposed markers into `%LOCALAPPDATA%\AntiAIHacker\rule_overrides.json`.
- **Backups:** `%LOCALAPPDATA%\AntiAIHacker\rule_backups\rule_overrides-*.json` (plus `rule_overrides-latest-before-apply.json`).
- Re-runs synthetic eval; if benign **FPR increases**, flags the update log and **reverts** from backup.
- Update log: `%LOCALAPPDATA%\AntiAIHacker\logs\update.jsonl`

```bash
python -m anti_ai_hacker.bots --update-once
```
