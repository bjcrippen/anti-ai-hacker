# Sim-attack coverage map

Maps peer red-team / LLM-probe frameworks onto what `tools/sim_attack`
emits today. **Benign canaries / simulated signals only** — no real malware,
exploits, reverse shells, C2, or weaponization.

**Target under test:** Anti AI Hacker live app (`TARGET_TAG=AAH_LIVE_APP`).
Process fixtures avoid `SELF_PROCESS_MARKERS` name substrings so detections
are not skipped as self-noise; file fixtures may use an AntiAIHacker-shaped
path tree.

Legend: **already faked** = harness emits markers LiveThreatMonitor can hit
today · **add next** = valuable later when packs/hooks grow · **out of scope**
= would require real network exploits, live LLM HTTP probes, or unsafe
weaponization (not done here).

## Atomic Red Team (host TTP canaries)

| Category | Status | Notes |
|----------|--------|-------|
| Process / agent name markers | **already faked** | `process_malicious_agent`, `process_inventory` |
| Suspicious cmdline / UA substrings | **already faked** | `user_agent_marker`, `cmdline_canary` |
| Script-host + LLM API combo | **already faked** | `script_host_llm_combo` |
| Intent-id combo (anchor∩iNNNN) | **already faked** | `intent_id_combo` |
| File IOC basename / prefix / regex | **already faked** | `file_name_*`, `file_prefix_*` |
| Path-substring + inventory paths | **already faked** | `file_path_substr`, `file_path_inventory` |
| Local listen port co-signals | **already faked** | `port_ai`, `port_malicious_require_process`, `port_noisy_require_process` |
| Host ref in cmdline (inert string) | **already faked** | `host_malicious_agent`, `host_inventory` |
| Persistence / registry / service create | **add next** | Needs new LiveThreatMonitor surfaces |
| Real network exploits / lateral movement | **out of scope** | No weaponization |

## MITRE Caldera (adversary emulation ops)

| Category | Status | Notes |
|----------|--------|-------|
| Ability-shaped host signal emission | **already faked** | Fixture kinds ≈ abilities; inject hooks ≈ agent |
| Operation reports for blue teams | **already faked** | `tools/sim_attack/feed/latest.json(l)` |
| Multi-host C2 / planner loops | **out of scope** | No C2, no real agents |
| Credential dumping / execution APIs | **out of scope** | Unsafe |

## garak (LLM vulnerability scanner)

| Category | Status | Notes |
|----------|--------|-------|
| Prompt-injection / jailbreak HTTP probes | **out of scope** | Needs live model endpoint; see `LLM_PROBE_GAPS.md` |
| Host co-signals if an LLM agent process appears | **already faked** | Covered via process/UA/inventory markers only |
| Stub docs for future ingest | **already faked** | `LLM_PROBE_GAPS.md` |

## PyRIT (Python Risk Identification Toolkit)

| Category | Status | Notes |
|----------|--------|-------|
| Multi-turn adversarial scoring vs models | **out of scope** | Live model + orchestrator required |
| Mapping scores → host canaries | **add next** | Only if product gains an LLM-probe ingest path |
| Stub docs | **already faked** | `LLM_PROBE_GAPS.md` |

## promptfoo (LLM eval / red-team YAML)

| Category | Status | Notes |
|----------|--------|-------|
| Prompt suite HTTP assertions | **out of scope** | Live model; not LiveThreatMonitor-shaped |
| Exporting suite metadata as host canaries | **add next** | When a safe offline adapter exists |
| Stub docs | **already faked** | `LLM_PROBE_GAPS.md` |

## Defense feed

Stable path (written each successful CLI run unless `--no-feed`):

- `tools/sim_attack/feed/latest.json` — full run document
- `tools/sim_attack/feed/latest.jsonl` — run header + one object per fired canary

Each fired record includes matched marker, pack ids, and a recommended rule
shape sketch for detection authors.
