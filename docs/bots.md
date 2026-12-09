# Research & auto-update bots

Synthetic patterns only. No real exploits or live-system attacks.

Community GitHub Q&A / intel routing (separate Agent SDK project): see
[`docs/community-intel-responder.md`](community-intel-responder.md) and
`community-intel-responder/`.

The **xAI API** is the intelligence layer for CIR replies, daytime research
enrichment, and miss analysis: [`docs/grok-api.md`](grok-api.md).

Research and auto-update bots are **always on** when the tray app (or
`python -m anti_ai_hacker.bots --loop`) is running. There are no tray toggles
and no optional X / Twitter posting.

## Research Bot (daily)

- **Schedule:** in-process 24h loop while the tray/loop is active; optional Windows Task Scheduler via `packaging/windows/register_daily_bots.ps1`.
- **Research log:** `%LOCALAPPDATA%\AntiAIHacker\logs\research.jsonl`  
  (Linux/macOS: `~/.anti_ai_hacker/logs/research.jsonl`)
- Each run logs either `new_pattern_added: false` or a new synthetic stand-in + proposal draft.
- `--research-once` may attach a `grok_analysis` enrichment via the xAI API (markers only). Use `--no-grok` to skip. Free-text: `--analyze-intel "..."`.

### Miss / FP / FN / error / version-mismatch telemetry (install-time consent)

- **Not** passive phone-home. Users mark FP/FN on live events or report a miss from Status / tray. The updater may also append local `error` / `version_mismatch` rows (still never uploaded by the app).
- **Install-time consent** (`miss_consent.json`): Approve → research-eligible automatically (no per-event prompts). **Deny → local log only; does not block install or product use.**
- **Log:** `%LOCALAPPDATA%\AntiAIHacker\logs\miss_telemetry.jsonl`  
  (Linux/macOS: `~/.anti_ai_hacker/logs/miss_telemetry.jsonl`)
- Rows include `research_eligible`, `severity` (`major`|`minor`), and `build_track` (`immediate_out_of_cycle`|`daily_5pm`). The `daily_5pm` token is legacy naming; the schedule is **2 PM Pacific** (see daily research workflow).
- `--export-miss-telemetry` exports only research-eligible pending rows.
- `--process-feedback` classifies approved pending rows → version-sync plan / error proposal / miss research handoff. Honors **local mirror** gate (`authority_allows_remote_apply` / pending compare): mismatch → surface for owner confirmation; **no auto-ship**.
- **Miss Telemetry Triage Bot:** `--triage-miss-telemetry` routes miss/FP/FN into durable `logs/miss_research_queue.jsonl` (major → out-of-cycle; minor → daily 2 PM Pacific) plus `proposals/miss-research/` notes. Also wired inside `--process-feedback` miss_research actions and the scheduler/`--once` cycle. **No silent product merges.**
- Cloud/Project intake: copy export → `internal/miss-telemetry/inbox.jsonl`, then `--triage-miss-telemetry --miss-inbox PATH` (or `--ingest-export` for the feedback loop).
- `--apply-version-sync` (with `--process-feedback`) rewrites drifted pins via `tools/check_version_sync.py --fix`.
- `--approve-remote` (with `--process-feedback`) records explicit owner approval past a local-vs-GitHub mirror hold.
- `--analyze-miss-telemetry` runs optional xAI API analysis on those approved pending rows (advisory; viability still required before build/auto-merge).
- **GitHub Helper Bot** relays related PRs/releases into chat only — not the fixer. **Community Intel Responder** may disclose this loop in Q&A — no product merges.

```bash
python -m anti_ai_hacker.bots --research-once
python -m anti_ai_hacker.bots --print-paths
python -m anti_ai_hacker.bots --export-miss-telemetry
python -m anti_ai_hacker.bots --process-feedback
python -m anti_ai_hacker.bots --process-feedback --apply-version-sync
python -m anti_ai_hacker.bots --triage-miss-telemetry
python -m anti_ai_hacker.bots --triage-miss-telemetry --miss-inbox path/to/inbox.jsonl
python -m anti_ai_hacker.bots --analyze-miss-telemetry
PYTHONPATH=. python3 -m tools.check_version_sync
PYTHONPATH=. python3 -m tools.check_version_sync --fix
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
