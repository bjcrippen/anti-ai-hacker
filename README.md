# Anti AI Hacker

Self-improving anti-AI-hacking **defense** framework in Python: synthetic attack simulation for lab scores, a **Live Threat Monitor** for pragmatic host signals, an evaluation loop, improvement proposals for human review, a Windows demo build with system tray and seven-day trial, plus always-on daily threat-research and auto-update bots.

Proposals from the CLI improvement loop are **never auto-applied** by the CLI itself; the always-on auto-update bot may apply proposed rule markers after a synthetic FPR check (with backup/revert).

## Architecture

```
simulate (synthetic) → evaluate → propose improvements → repeat
                +
Live Threat Monitor (host signals → status UI; containment only with user confirm)
```

| Module | Role |
|--------|------|
| `anti_ai_hacker/defender/` | Heuristic rules + lightweight anomaly-detection stub; classifies requests as allow/block |
| `anti_ai_hacker/simulation/` | Builds benign and attack-*like* **synthetic** test batches (incl. AI-driven stand-ins) |
| `anti_ai_hacker/evaluation/` | Overall + **per-pattern** blocked / slipped / FPR metrics |
| `anti_ai_hacker/improvement/` | Writes suggested diffs and rule snippets under `proposals/` for review |
| `anti_ai_hacker/ui/live_monitor.py` | Background LIVE host-signal watcher (processes / sensitive dirs / AI ports) |
| `anti_ai_hacker/ui/containment*.py` | Permission-gated quarantine / delete for installed-payload candidates |
| `anti_ai_hacker/ui/threat_intel_xref.py` | Live NVD/KEV/advisory cross-ref before containment offer (offline pack fallback) |
| `anti_ai_hacker/ui/miss_telemetry.py` | User-labeled miss/FP/FN + local error/version-mismatch → JSONL for research/feedback handoff (not phone-home) |
| `anti_ai_hacker/bots/feedback_loop.py` | Ingest approved rows → version sync / error proposals; local-mirror gate before ship |
| `anti_ai_hacker/cli.py` | Main loop entry point |

Shared types live in `anti_ai_hacker/models.py`.

Public references for AI-driven pattern stand-ins: [`docs/ai-attack-patterns.md`](docs/ai-attack-patterns.md).  
Release notes: [`docs/RELEASE_NOTES.md`](docs/RELEASE_NOTES.md).  
Community GitHub Q&A bot: [`docs/community-intel-responder.md`](docs/community-intel-responder.md) (`owner-contact` / `research-queue` issue templates).  
xAI API intelligence layer (CIR / daytime research / miss analysis): [`docs/grok-api.md`](docs/grok-api.md).

**Project status:** maintained by a single developer trying this out to see if it is a viable approach.

## Safety boundary

- Simulations use **synthetic test inputs only**: malformed strings, inert injection-*style* keyword markers, prompt-injection placeholders, recon-bot path probes, phishing-pretext markers, poisoning-probe tokens, fuzz-mutation shapes, rate-spike sequences, unusual method names.
- **No** real exploit payloads, malware, unauthorized-access tooling, or attack procedures against live systems.
- The **Live Threat Monitor** watches host signals (processes, sensitive dirs, ports, cmdline/UA/canaries) and surfaces **reactionary Status** in the tray UI. Slip-class hits use block-first Allow/Deny as an **in-app hold** (no OS kill/firewall). Inventory-only AI tooling stays Status-only. Installed-payload hits may **offer** quarantine or delete, but **never** act without explicit user confirmation (quarantine and delete each have their own confirm). Before the offer UI, the app attempts a live NVD/CISA KEV/advisory cross-ref (offline signature-pack ``intel_tags`` if live lookup fails). No silent remediation; network blocking is out of scope. Miss/FP/FN research handoff is **install-time consent only**. Local mirror authority remains source of truth for config/apply gates.
- The improvement module emits review artifacts (`proposals/*.md`, `*.json`) and does not patch defender source or reload rules automatically.

## Quick start

Requires Python 3.10+. Runtime dependencies: **stdlib only** (tray UI optional extras).

```bash
# from repo root
python3 -m anti_ai_hacker --rounds 1

# JSON summary including metrics.by_pattern
python3 -m anti_ai_hacker --json --proposals-dir ./proposals

# list synthetic scenarios / AI pattern stand-ins
python3 -m anti_ai_hacker --list-scenarios

# LiveThreatMonitor canary harness (synthetic host-signal fixtures only;
# targets Anti AI Hacker under test; writes tools/sim_attack/feed/)
python3 -m tools.sim_attack
```

Developer docs for the live-signature canary harness:
[`tools/sim_attack/README.md`](tools/sim_attack/README.md),
coverage map [`tools/sim_attack/COVERAGE.md`](tools/sim_attack/COVERAGE.md).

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

## Windows demo packaging (tray + installer)

The public Windows product is the **demo** build (DEMO banner, preloaded
synthetic lab data, Live Threat Monitor, 7-day trial). Build on a **Windows**
machine (or via the `Build Windows Demo EXE` GitHub Actions workflow):

```powershell
# Requires Inno Setup 6 (choco install innosetup -y)
powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows_demo.ps1
# → C:\dist\AntiAIHacker-Demo-Setup.exe  (double-click installer + progress bar)
# → C:\dist\AntiAIHacker-Demo.exe        (portable / in-app updater asset)
```

**Install on Windows:** download `AntiAIHacker-Demo-Setup.exe` from the GitHub
Release and double-click it. Default install folder:
`%LOCALAPPDATA%\Programs\AntiAIHackerDemo\` (app data / consent under
`%LOCALAPPDATA%\AntiAIHacker\`). No PowerShell `.ps1` installer.

Owner-machine mirror (Cloud Agents VM ≠ this PC; Project chat/voice is
presence for the merge gate, not a completed sync):

```powershell
powershell -ExecutionPolicy Bypass -File packaging\windows\Sync-LocalMirror.ps1
# or stepwise:
powershell -ExecutionPolicy Bypass -File packaging\windows\Initialize-LocalMirror.ps1
powershell -ExecutionPolicy Bypass -File packaging\windows\Compare-LocalMirror.ps1
```

Project merge-gate probe (cloud-safe; absence allows, never invents sync):
[`docs/local-mirror-pc-online-gate.md`](docs/local-mirror-pc-online-gate.md).

Tray menu (grouped): **Open Status…** · **Get Help…** · **Run lab eval now** ·
**Report a miss…** · **Check for updates…** · **Live Threat Monitor**
(default **ON**) · **Start on login** (default OFF, HKCU Run key / Startup
shortcut) · **Exit**. App updates from GitHub releases always ask first and
are gated by `authority_allows_remote_apply` (match or explicit approval only;
No leaves the current build unchanged) — no silent auto-install and no silent
trust of GitHub.

Dev tray launch:

```bash
pip install -r requirements-windows.txt
python -m anti_ai_hacker.win_app --demo
```

Demo details and trial behavior: [`docs/DEMO.md`](docs/DEMO.md).  
Personal Windows EXE is **on-demand only** (explicit `workflow_dispatch`; not
automatic with demo): [`docs/personal-windows-release.md`](docs/personal-windows-release.md).

### Live Threat Monitor

Enabled **by default**; clear tray checkbox toggles it. Polls:

- process name / cmdline markers for common LLM & agent CLIs
- shallow mtime changes under sensitive dirs (`.ssh`, `.aws`, …)
- listening AI-tooling ports and cmdline references to common LLM API hosts

Hits land in the status store as `live_*` events with counts — separate from
synthetic EvalMonitor metrics used for lab scores. Status shows them in two
plain-language lists (**Possible AI threats** / **Possible non-AI threats**);
tap a row for Allow / Disallow / Report error (Access hold + miss telemetry).

## Research & auto-update bots

Always on while the tray app (or `python -m anti_ai_hacker.bots --loop`) is running — no tray toggles and no X/Twitter posting from the app.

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
