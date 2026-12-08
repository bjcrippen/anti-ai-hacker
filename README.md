# Anti AI Hacker

Self-improving **defense** framework in Python: simulate synthetic traffic, evaluate a defender, and propose rule/threshold changes for **human review**.

Proposals are **never auto-applied**.

## Architecture

```
simulate (synthetic) → evaluate → propose improvements → repeat
```

| Module | Role |
|--------|------|
| `anti_ai_hacker/defender/` | Heuristic rules + lightweight anomaly-detection stub; classifies requests as allow/block |
| `anti_ai_hacker/simulation/` | Builds benign and attack-*like* **synthetic** test batches |
| `anti_ai_hacker/evaluation/` | Scores blocked / slipped-through / false-positive rate |
| `anti_ai_hacker/improvement/` | Writes suggested diffs and rule snippets under `proposals/` for review |
| `anti_ai_hacker/cli.py` | Main loop entry point |

Shared types live in `anti_ai_hacker/models.py`.

## Safety boundary

- Simulations use **synthetic test inputs only**: malformed strings, inert injection-*style* keyword markers, rate-spike timestamp sequences, unusual method names.
- **No** real exploit payloads, malware, unauthorized-access tooling, or attack procedures against live systems.
- The improvement module emits review artifacts (`proposals/*.md`, `*.json`) and does not patch defender source or reload rules automatically.

## Quick start

Requires Python 3.10+. Runtime dependencies: **stdlib only**.

```bash
# from repo root
python -m anti_ai_hacker --rounds 2

# machine-readable summary
python -m anti_ai_hacker --json --proposals-dir ./proposals

# list synthetic scenarios
python -m anti_ai_hacker --list-scenarios
```

Optional editable install:

```bash
pip install -e .
anti-ai-hacker --rounds 1
```

## Demo loop

1. Fit the anomaly stub on a benign synthetic baseline.
2. Classify a mixed batch (benign holdout + attack-like fixtures).
3. Print metrics: blocked, slipped through, false positive rate, detection rate.
4. Write human-reviewable proposals (diffs / rule snippets / threshold tweaks).
5. Repeat for `--rounds N` without applying any proposal.

## Development

```bash
pip install -e ".[dev]"
pytest
```
