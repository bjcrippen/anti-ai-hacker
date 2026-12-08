# Anti AI Hacker

Self-improving anti-AI-hacking **defense** framework in Python: synthetic attack simulation, an evaluation loop, improvement proposals for human review, a Windows demo build with system tray and seven-day trial, a daily threat-research bot, and a rules auto-update bot.

Proposals from the CLI improvement loop are **never auto-applied** unless the separate auto-update bot is explicitly enabled.

## Architecture

```
simulate (synthetic) → evaluate → propose improvements → repeat
```

| Module | Role |
|--------|------|
| `anti_ai_hacker/defender/` | Heuristic rules + lightweight anomaly-detection stub; classifies requests as allow/block |
| `anti_ai_hacker/simulation/` | Builds benign and attack-*like* **synthetic** test batches (incl. AI-driven stand-ins) |
| `anti_ai_hacker/evaluation/` | Overall + **per-pattern** blocked / slipped / FPR metrics |
| `anti_ai_hacker/improvement/` | Writes suggested diffs and rule snippets under `proposals/` for review |
| `anti_ai_hacker/cli.py` | Main loop entry point |

Shared types live in `anti_ai_hacker/models.py`.

Public references for AI-driven pattern stand-ins: [`docs/ai-attack-patterns.md`](docs/ai-attack-patterns.md).

## Safety boundary

- Simulations use **synthetic test inputs only**: malformed strings, inert injection-*style* keyword markers, prompt-injection placeholders, recon-bot path probes, phishing-pretext markers, poisoning-probe tokens, fuzz-mutation shapes, rate-spike sequences, unusual method names.
- **No** real exploit payloads, malware, unauthorized-access tooling, or attack procedures against live systems.
- The improvement module emits review artifacts (`proposals/*.md`, `*.json`) and does not patch defender source or reload rules automatically.

## Quick start

Requires Python 3.10+. Runtime dependencies: **stdlib only**.

```bash
# from repo root
python3 -m anti_ai_hacker --rounds 1

# JSON summary including metrics.by_pattern
python3 -m anti_ai_hacker --json --proposals-dir ./proposals

# list synthetic scenarios / AI pattern stand-ins
python3 -m anti_ai_hacker --list-scenarios
```

Optional editable install:

```bash
pip install -e .
anti-ai-hacker --rounds 1
```

## Demo: per-pattern metrics

```bash
python3 -m anti_ai_hacker --rounds 1 --proposals-dir ./proposals
```

The CLI prints a **Per-pattern detection** table (`atk` / `block` / `slip` / `detect` / `FPR`) for families such as `prompt_injection`, `vuln_scan_bot`, `ai_phishing`, `model_poisoning_probe`, and `llm_fuzz_campaign`. Patterns that slip generate **review-only** proposal files under `./proposals/`.

For machine-readable output:

```bash
python3 -m anti_ai_hacker --json --rounds 1 | python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps(d['rounds'][0]['metrics']['by_pattern'], indent=2))"
```

## Demo loop

1. Fit the anomaly stub on a benign synthetic baseline.
2. Classify a mixed batch (benign holdout + classic + AI-driven attack-like fixtures).
3. Print overall and per-pattern metrics.
4. Write human-reviewable proposals for any pattern that slipped (diffs / rule snippets / threshold tweaks).
5. Repeat for `--rounds N` without applying any proposal.

## Windows packaging (tray + installer)

On a **Windows** build machine:

```powershell
# Standard tray exe
powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows.ps1
# → dist\AntiAIHacker.exe

# Demo / sharing build (DEMO banner, preloaded synthetic data, 7-day trial)
powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_demo.ps1
# → dist\AntiAIHacker-Demo.exe

# Install to a user-chosen folder under C: (default %LOCALAPPDATA%\Programs\…)
powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1
powershell -ExecutionPolicy Bypass -File packaging\windows\install.ps1 -Demo
```

Tray menu: **Open Status…** · **About / Disclaimers…** · **Run Eval Now** ·
**Trusted Apps Whitelist…** · **Check for updates now** · **Silent install updates** ·
**Start on Login** (default OFF) · **Exit**. Daily research, rules updater, and
GitHub app update checks run always on (no enable toggles).

Dev tray launch:

```bash
pip install -r requirements-windows.txt
python -m anti_ai_hacker.win_app          # standard
python -m anti_ai_hacker.win_app --demo   # demo mode
```

Demo details and trial behavior: [`docs/DEMO.md`](docs/DEMO.md).

## Research & auto-update bots

Always on in tray builds: daily research bot and rules auto-update bot (no X/Twitter posting).

```bash
python -m anti_ai_hacker.bots --print-paths
python -m anti_ai_hacker.bots --research-once
python -m anti_ai_hacker.bots --update-once
```

Details: [`docs/bots.md`](docs/bots.md).

## Development

```bash
pip install -e ".[dev]"
pytest
```
