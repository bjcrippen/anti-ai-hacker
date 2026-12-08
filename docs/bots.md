# Research & auto-update bots

Synthetic patterns only. No real exploits or live-system attacks.

## Research Bot (daily)

- **Schedule:** in-process 24h loop when tray toggle is on; optional Windows Task Scheduler via `packaging/windows/register_daily_bots.ps1`.
- **Tray toggle:** `Research Bot (daily)` (default **OFF**).
- **Research log:** `%LOCALAPPDATA%\AntiAIHacker\logs\research.jsonl`  
  (Linux/macOS: `~/.anti_ai_hacker/logs/research.jsonl`)
- Each run logs either `new_pattern_added: false` or a new synthetic stand-in + proposal draft.

```bash
python -m anti_ai_hacker.bots --research-once --force
python -m anti_ai_hacker.bots --print-paths
```

## Auto-Update Bot

- **Tray toggle:** `Auto-Update Bot` (default **OFF**, independent of research).
- Chains off research log rows with `new_pattern_added: true` and `processed_by_update: false`.
- Applies proposed markers into `%LOCALAPPDATA%\AntiAIHacker\rule_overrides.json`.
- **Backups:** `%LOCALAPPDATA%\AntiAIHacker\rule_backups\rule_overrides-*.json` (plus `rule_overrides-latest-before-apply.json`).
- Re-runs synthetic eval; if benign **FPR increases**, flags the update log and **reverts** from backup.
- Update log: `%LOCALAPPDATA%\AntiAIHacker\logs\update.jsonl`

```bash
python -m anti_ai_hacker.bots --update-once --force
```

## Optional X posting

- **Tray toggle:** `Post Defense Updates to X` (default **OFF**).
- Credentials file (paste only; never hardcoded):  
  `%LOCALAPPDATA%\AntiAIHacker\x_credentials.json`
- Expected keys (use bearer **or** OAuth 1.0a user context):
  - `bearer_token`
  - `api_key`, `api_secret`, `access_token`, `access_token_secret`
- Sample post text:
  `Anti AI Hacker update: patterned defense for \`agentic_tool_abuse\`. Added: agentic_tool_abuse_marker. Detection 0% → 100%. Synthetic lab traffic only.`
- On post failure: error logged on the update record; bot continues.

```bash
python -m anti_ai_hacker.bots --write-x-template
```
