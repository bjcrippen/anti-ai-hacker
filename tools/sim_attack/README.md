# Simulated attack harness (`tools/sim_attack`)

**Purpose:** exercise Anti AI Hacker’s **detection and response paths**
(`LiveThreatMonitor` + offline `anti_ai_hacker/data/live_signatures/` packs)
with **benign canary markers** framed as probes against the **Anti AI Hacker
live app under test**.

This is the host-signal twin of the existing lab loop in
`anti_ai_hacker/simulation/` (used by `python -m anti_ai_hacker`). Lab traffic
scores synthetic HTTP-like samples; this harness injects mock process / file /
network fixtures into the live monitor’s existing test inject hooks and writes
a **defense-team feed** for rule authors.

## Safety boundary

- Payloads are **synthetic markers**: process name strings, UA substrings,
  cmdline canaries, IOC filenames, and port numbers as **fixture objects /
  log-shaped strings**.
- **No** real exploits, malware, reverse shells, weaponization, live C2
  connections, or attack procedures against systems.
- Malicious-looking hostnames from signature packs appear only as **inert
  substrings** inside mock command lines — the harness never resolves or
  connects to them.
- Ports are reported via injected `LiveFinding` objects — **no socket bind**.

## Targeting Anti AI Hacker

| Mechanism | Detail |
|-----------|--------|
| Product | `TARGET_PRODUCT = "Anti AI Hacker"` |
| Process tag | `TARGET_TAG = "AAH_LIVE_APP"` on fixture cmdlines |
| Why not the product name in cmdlines? | `LiveThreatMonitor` skips lines containing `antiaihacker` / `anti_ai_hacker` / `anti-ai-hacker` (`SELF_PROCESS_MARKERS`) |
| File tree | Paths under `/tmp/AntiAIHacker/...` (and ProgramData-shaped medium IOCs) so file detections look like probes near an AAH install |
| Defense feed | Records `target.product` / `target.tag` + how-targeting prose |

See [`COVERAGE.md`](COVERAGE.md) for peer-framework mapping and
[`LLM_PROBE_GAPS.md`](LLM_PROBE_GAPS.md) for garak/PyRIT/promptfoo stubs.

## OpenAI Daybreak / Codex Security status

| Surface | What it is | Usable here? |
|---------|------------|--------------|
| [Daybreak Red Team](https://openai.com/daybreak/red-team/) | Defense-testing / Trusted Access early access | **No** — access-gated; not a downloadable attacker kit |
| [GPT-Red](https://openai.com/) | Internal OpenAI red teaming | **Not released** |
| [`@openai/codex-security`](https://github.com/openai/codex-security) (`cs`) | Defense Factory style **repo scanning** CLI/SDK | Optional docs only — scans *your* code; does not emit fake host-signal attacks |

This harness **does not require** Daybreak Red Trusted Access. See
[`CODEX_SECURITY.md`](CODEX_SECURITY.md) for optional Blue/Red workflow notes.

Do **not** pull third-party “codex-attack” kits or real exploit emitters.

## One-command run

From the repository root (Python 3.10+):

```bash
python3 -m tools.sim_attack
```

JSON (fixtures + detections) on stdout; feed paths on stderr when `--json`:

```bash
python3 -m tools.sim_attack --json
```

List planned fixtures without running the monitor:

```bash
python3 -m tools.sim_attack --list-fixtures
```

Skip feed write / custom feed directory:

```bash
python3 -m tools.sim_attack --no-feed
python3 -m tools.sim_attack --feed-dir /tmp/aah-feed
```

Exit code `0` when process, file, and network canaries all produce at least one
`LiveThreatMonitor` hit; `1` otherwise.

## Defense feed

Stable path: [`feed/`](feed/) → `latest.json` + `latest.jsonl`.

Each fired canary lists the matched marker, pack ids, and a recommended
detection rule-shape sketch for AI defense teams.

## How it hooks up

```
live_signatures/*.json
        │
        ▼
 tools/sim_attack/canary_fixtures.py   ← pick markers → mock cmds / paths / findings
        │                              ← target=AAH_LIVE_APP
        ▼
 tools/sim_attack/runner.py
        │  injects process_lister / file_snapshotter / network_scanner
        ▼
 LiveThreatMonitor.run_once()          ← same hooks as tests/test_live_monitor.py
        │
        ├─► StatusStore.record_live_hit(...)
        └─► tools/sim_attack/feed/latest.json(l)  ← defense-team rule feed
```

Related product paths:

- Lab sim→eval: `anti_ai_hacker/simulation/` + `anti_ai_hacker/cli.py`
- Live monitor: `anti_ai_hacker/ui/live_monitor.py`
- Packs: `anti_ai_hacker/data/live_signatures/`
- Pytest: `tests/test_sim_attack_harness.py`
