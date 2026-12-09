---
cursor:
  subagentId: "bc-2510429f-42ad-5f58-8e05-3e41e544e643"
doc_role: bot_research_notes
consumer: anti_ai_hacker_live_monitor_and_defender
coding_status: implemented_partial_0_1_10_pr
updated: 2026-12-08T04:02:00-08:00
build_note: "2026-12-08 America/Los_Angeles daytime research pass — new Eye/Netskope/MMD/Sophos ARTEX + MCP inventory sources tagged implement_later; 5PM coding of #7/#8 still separate"
canonical_path: /cursor/stores/bc-4c405f9b-74ca-48d6-b82a-11d58b52729a/docs/community-ai-threat-intel.md
---

# BOT NOTES — AI threat sources for LiveThreatMonitor / AI Defender

> **IMPLEMENTATION GATE:** All findings in this file are tagged for **later coding into Anti AI Hacker / AI Defender**. This research pass does not ship product behavior by itself. When a coding step is authorized, consume rows with `live_monitor_action` ∈ {`add_markers`, `add_file_markers`, `add_combo_heuristic`} and `implement_later` ∈ {`detection_list_addition`, `patterns_folder_entry`, `new_module`} first. Do **not** treat low-confidence legitimate LLM API domains as blocklists. Suricata/NIDS-only rows stay `skip_nids` until AAH has a network IDS path.

## Schema (every SOURCE / FINDING block)

| Field | Values |
|-------|--------|
| `source_id` | stable slug |
| `category` | `community` \| `commercial` \| `gov_standards` \| `academic` \| `vendor_advisory` \| `public_discussion` \| `proprietary_tool` |
| `url` | primary URL |
| `license` | SPDX or noted |
| `signal_types` | `process` \| `port` \| `host` \| `file` \| `prompt` \| `ua` \| `ids` \| `taxonomy` |
| `extractable` | concrete fields/paths a bot can parse |
| `live_monitor_action` | `add_markers` \| `add_file_markers` \| `add_combo_heuristic` \| `eval_only` \| `needs_nids` \| `taxonomy_only` \| `skip` |
| `priority` | `P0`–`P3` |
| `confidence` | `high` \| `medium` \| `low` |
| `implement_later` | `patterns_folder_entry` \| `detection_list_addition` \| `new_module` \| `eval_fixture_only` \| `skip_nids` \| `skip` \| `taxonomy_tag_only` \| `commercial_eval_only` |
| `notes` | one-line bot hint |

## Miss telemetry severity classification (major vs minor)

Used by LiveThreatMonitor miss/FP/FN reporting and the daytime research bot. See also workflow `ai-defender-daily-research-build.md` and `docs/live-monitor-miss-telemetry.md`.

| Class | Criteria (any one may qualify as major) | Pipeline |
|-------|-----------------------------------------|----------|
| **Major** | (1) **High severity:** user-labeled or system severity is critical / `malicious_agent` core miss (FN on confirmed ARTEX/AOF/C2-class marker, or FP that would quarantine/block a widely used benign app). (2) **Widespread impact:** same miss pattern likely to hit many hosts (broad process/port/file prefix, default TEMP/Public watches, common LLM client names). (3) **Core detection gap:** missing coverage for a P0 encoded IOC family already in packs (Huntress/FBI/CISA ARTEX-AOF class) or a regression that disables pack loading. | Fast-track: research immediately → code counter → **viability required** → **immediate out-of-cycle build PR** (do not wait for the daily 2 PM Pacific build). Auto-merge after viability when local mirror authority allows. |
| **Minor** | Single-host edge case; inventory-only label wrong; non-blocking FP already known (e.g. substring noise); taxonomy/NIDS/prompt gaps deferred by design; cosmetic severity wording. | Normal daily cycle: research → viability → **2 PM Pacific** build (`daily_5pm` token is legacy naming). |

Default when unclear: treat as **major** if the event involves `malicious_agent` FN or ARTEX/FBI P0 markers; otherwise **minor**.

## Current product baseline (read-only context)

- LiveThreatMonitor 0.1.8: hardcoded `SUSPICIOUS_PROCESS_MARKERS`, `SUSPICIOUS_LISTEN_PORTS`, `LLM_API_HOST_MARKERS` in `anti_ai_hacker/ui/live_monitor.py` (PR #4 / main as applicable).
- `anti_ai_hacker/data/dynamic_patterns/` empty; schema today = synthetic **eval** `TrafficSample` JSON (`bots/dynamic_patterns.py`), not host signatures.
- Preferred coding shape: offline JSON signature pack loaded by live monitor + optional eval fixtures under `dynamic_patterns/`.
- Related inventory: `/cursor/stores/bc-4c405f9b-74ca-48d6-b82a-11d58b52729a/internal/threat-db-inventory.md`

## Priority queue for coding bots (highest first)

1. `SRC-AIDFIR-CATALOG` → process/port/path markers (`detection_list_addition` + `patterns_folder_entry`)
2. `SRC-AIDISCO` → widen inventory ports/processes (`detection_list_addition`)
3. `SRC-THREATDEFENCE-IOCS` → med/high domains + process/file strings only (`detection_list_addition`; exclude low-confidence legit APIs)
4. `SRC-MMD-ARTEX-PACK` / `SRC-EYE-ARTEX-IR` / `SRC-HUNTRESS-ARTEX` / `SRC-FBI-PSA-SI` / `SRC-FBI-ARTEX-FLASH` → ARTEX file/UA/`zz`/`artx`/`iNNNN`/webshell markers (`detection_list_addition`)
5. `SRC-SOPHOS-ARTEX` / `SRC-NETSKOPE-ARTEX-BEHAVIOR` / `SRC-SRM-ARTEX` → host canary + path widen (`detection_list_addition`)
6. `SRC-AIPT` → offensive-agent process/file fingerprints (`detection_list_addition`)
7. `SRC-CREDENZO` / `SRC-MCPSEC` / `SRC-AGUARA` → MCP client config path inventory (`detection_list_addition` | `new_module`)
8. `SRC-SPLUNK-LOCAL-LLM` / `SRC-MSFT-MACOS-AI-HUNT` → widen local-LLM + OpenClaw process/port/file markers (`detection_list_addition`)
9. `SRC-GTIG-PROMPTFLUX` / `SRC-MSFT-SESAMEOP` / `SRC-GTIG-ARTEX-FRIENDS` → file + combo heuristics (`detection_list_addition` / `new_module`)
10. `SRC-WIZ-INTENT-IDS` / `SRC-STRAND-ARTEX` → intent-ID + naming-pattern heuristics (`detection_list_addition` | `new_module`)
11. `SRC-PROMPTBADGER` / `SRC-NOVA` / `SRC-BAWBEL-SCANNER` / `SRC-AGUARA` / `SRC-ACADEMIC-MCPVENOM` → eval fixtures / MCP description patterns (`eval_fixture_only` / `patterns_folder_entry`)
12. Taxonomy: `SRC-ATLAS` / `SRC-AVE-STANDARD` / `SRC-CISA-AOF` / `SRC-OWASP-MCP-TOP10` (`taxonomy_tag_only`)
13. Everything `skip_nids` / `commercial_eval_only` / `skip` — defer

---

## Classification rules — miss telemetry major vs minor

> Used by `anti_ai_hacker/ui/miss_telemetry.classify_miss_severity` and the daytime research → build workflow. **Labels are user/operator-provided** (FP/FN/miss cannot be inferred passively without ground truth). Full honesty notes: `docs/live-monitor-miss-telemetry.md`.

**Install-time consent (required for research handoff):** Approve once at install/first-run → rows are research-eligible with no per-miss prompts. **Deny does not block install or product use** — local JSONL only; export/pending for research stays empty. Flag: `miss_consent.json`.

| Class | `severity` | `build_track` | After viability |
|-------|-----------|---------------|-----------------|
| **Major** | `major` | `immediate_out_of_cycle` | Immediate out-of-cycle build PR → **auto-merge** (do not wait for the daily 2 PM Pacific build) |
| **Minor** | `minor` | `daily_5pm` | Normal daily research → **2 PM Pacific** build (`daily_5pm` is legacy token) → **auto-merge** |

### Major when any of these hold (monitor / classifier criteria)

1. Signal text or signature severity is `malicious_agent` (process or host packs).
2. High file IOC / AI-malware language, or family markers (`artex`, `artx`, webshell, PromptSteal/PromptFlux).
3. Widespread network exposure language (non-loopback / `0.0.0.0` / public bind).
4. Miss/FN involving credential-path activity (`.ssh`, `.aws`, Credentials, gnupg, …).
5. User notes describe critical / compromise / exfil / C2 / breach / widespread impact.
6. False positive on a high-severity rule (trust/disable risk).
7. Explicit user severity override → `major`.

### Minor otherwise

- Shadow-AI inventory noise, inventory-only legitimate LLM API hosts, gated noisy ports without elevated markers.
- Free-form misses without critical language / major markers.
- Explicit user severity override → `minor`.

### Intake path for research bots

- Local: `%LOCALAPPDATA%\AntiAIHacker\logs\miss_telemetry.jsonl` (pending: `processed_by_research: false`).
- Project/cloud: copy/export → `internal/miss-telemetry/inbox.jsonl` (not auto-synced from end users).
- CLI: `python -m anti_ai_hacker.bots --export-miss-telemetry`

---

## SOURCES

### SRC-AIDFIR-CATALOG
- category: community
- url: https://github.com/depalmar/ai-dfir-toolkit
- api: https://raw.githubusercontent.com/depalmar/ai-dfir-toolkit/main/artifacts/docs/api/catalog.json
- also: detections https://github.com/depalmar/ai-dfir-toolkit (Sigma/YARA/Suricata); site https://depalmar.github.io/ai-dfir-toolkit/
- license: Apache-2.0 (code/rules); CC-BY-4.0 (catalog data)
- signal_types: process, port, file, host, ids, taxonomy
- extractable: `catalog.json` entries → `artifacts.process[].name`, listener ports, Windows paths; `07-runtime-ai-malware` Sigma/YARA strings; `iocs.csv` / `intel.json`
- live_monitor_action: add_markers
- priority: P0
- confidence: high
- implement_later: detection_list_addition | patterns_folder_entry
- notes: Best host inventory pack. Skip generic `python`/`node` process names unless path/cmdline constrained. Suricata subset → skip_nids.

### SRC-AIDFIR-RUNTIME-MALWARE
- category: community

---

## Snapshot note

This is a **bundled snapshot** of Project store research notes for the Community Intel Responder.
Live store path: `/cursor/stores/bc-4c405f9b-74ca-48d6-b82a-11d58b52729a/docs/community-ai-threat-intel.md`
Refresh this file when syncing store research into the bot knowledge pack.

## CONCRETE MARKER CANDIDATES (coding cheat-sheet)

### process_add (shadow_ai_inventory) — implement_later: detection_list_addition
From AIDFIR/AIDisco/Behest/Splunk/MSFT-macOS (beyond 0.1.8 list):
- `gpt4all`, `jan`, `localai`, `open-webui`, `textgen`, `llama-server`, `llama-cli`, `llama-run`, `vllm`, `kobold`, `koboldcpp`, `faraday`, `anythingllm`, `librechat`, `n8n` (workflow; optional high-FP — gate), `hermes`, `opencode`, `nutstudio`, `oobabooga`, `text-generation-webui`, `openclaw`, `ollama_llama_server`, `ollama-runner`, `codex`, `codex-cli`, `claude-code`, `mcp-server`
- Offensive (malicious_agent severity): mine AIPT/ThreatDefence/CISA-AOF process_creation names for `artex`, `hexstrike`, `pentagi`, `cairn`, `strix`, `cyberstrike`, `decepticon`, `pentestgpt` (substring careful)

### port_add (shadow_ai_inventory) — implement_later: detection_list_addition
- `4891` GPT4All
- `8000` vLLM common
- `9931` llama.cpp current default
- `18789` OpenClaw local WebSocket gateway (SRC-MSFT-MACOS-AI-HUNT)
- `8787`,`8790`,`8890`,`5435` ARTEX console/DB listen set (SRC-MMD-ARTEX-PACK osquery) — tag malicious_agent when co-signaled with artex path/UA
- keep existing 11434,1234,7860; demote standalone 5000/8080 severity or require process co-signal

### host_add
**inventory_hosts** (interesting, not block): expand with shadow-ai-detector style consumer/API hosts — `chatgpt.com`, `claude.ai`, `gemini.google.com`, `api.openai.com` (already), `openrouter.ai`, `api.together.xyz`, `huggingface.co`, `generativelanguage.googleapis.com` (already)
**malicious_agent_hosts** (med/high ThreatDefence domains only): pull from `feeds/domains.txt` / indicators.csv confidence filter — e.g. framework C2/telemetry domains; NEVER merge low-confidence legit AI APIs into this set; Eye/MMD `artex.lol` family → NIDS/optional only (skip_nids default)
**ua_add (malicious_agent)**: substrings `artex`, `artex-auth-pentest`, `artex-readonly/`, `artex-pentest/`, `artex-audit/`, `ARTEX-worker/`, `artex-verify-i`, `artex-selfupdate`, `artex-enrich/`, `Mozilla/5.0 (ARTEX)`, `ArtExVerify/`, `ArtEx/1.0`, `norma/`, `scopeweaver`, `spa-api-recon` (FBI/Datadog/Wiz/Eye/Netskope/MMD) — only when UA/cmdline visible
implement_later: detection_list_addition | patterns_folder_entry

### file_add — implement_later: detection_list_addition
- `thinking_robot_log.txt`
- `OpenAIAgent.Netapi64` / `Netapi64.dll` (SesameOp-derived)
- optional: `.well-known/mcp.json`, `.well-known/agent.json` under watched trees
- MCP client configs (shadow inventory): `mcp.json`, `claude_desktop_config.json`, `.mcp.json`, `mcp_config.json`, `claude_mcp_config.json` under known client roots (SRC-CREDENZO/MCPSEC)
- agent instruction/settings: `AGENTS.md`,`CLAUDE.md`,`.cursorrules`,`.windsurfrules`,`.clinerules`,`.claude/settings.json` (SRC-AGUARA; inventory + later content scan)
- `ProgramData\info` / `info.txt` (PROMPTSTEAL-derived; high FP risk — medium severity / path constrained)
- ARTEX (Huntress/Strand/FBI/Eye/Sophos/S-RM/MMD): `artx_*` under `%TEMP%` / `C:\Users\Public\`; `artx*.ps1`; `i*_*.ps1` / `i\d+_*.ps1`; `/tmp/zz*.jsp`; `/tmp/zzorig.txt`; `zz.aspx`; `zzartx*.php`; `/opt/artex/`; `/tmp/x.php5`; skill/context `SKILL.md`,`SOUL.md`,`MEMORY.md`,`AGENTS.md` (inventory; content review separate); PHP2Shell skill dir name
- canary substrings in file/cmdline: `ARTEX_WRITE_PROBE`,`ARTEX-PROBE-0001`,`ARTX_PERSIST_OK`,`MARKER123`,`ARTX123`,`### ARTX-AGENT`,`X-ARTX-KEY`
- LaunchAgents plist name contains `openclaw` (macOS)
- optional docker image name substrings `tomicdd/artex`,`congdonglinux/artex` if container inventory available

### combo_heuristics — implement_later: new_module
1. script_host ∈ {wscript,cscript,powershell} AND cmdline_host ∈ {generativelanguage.googleapis.com, huggingface.co}
2. listen port AI AND bind_address not loopback → elevated exposure
3. process marker AND malicious_agent_host (not inventory_host alone)
4. filename/account/UA contains (`artex`|`pentest`|`probe`|`zz`) AND matches `i\d{2,}` intent-ID shape (Wiz/Huntress) — malicious_agent
5. AI parent ∈ {ollama,openclaw,node} spawning sensitive child ∈ {curl,wget,osascript,launchctl,security} (MSFT macOS hunt; high FP — gate)
6. MCP config path present AND process marker `mcp-server`/stdio child without allowlist (Credenzo shadow idea; gate heavily)
7. listen ∈ {8787,8790,8890,5435} AND (path `/opt/artex` OR UA/file `artex`/`artx`) — malicious_agent console

### eval / dynamic_patterns — implement_later: patterns_folder_entry | eval_fixture_only
- promptbadger PI-001/004/005 keyword shapes as inert markers
- markdown image exfil placeholder body samples
- jailbreak persona markers (DAN etc.) as short substrings — not full jailbreak payloads
- MCP tool-description poisoning shapes (imperative+URL; encoded blobs) from mcpvenom/theriac/Aguara — inert samples only
- SQL probe placeholders `ARTEX' UNION SELECT` (S-RM) as defender body samples

---

## LIVE_MONITOR CODING CONTRACT (for implementer)

```text
IF implement_later == detection_list_addition AND signal in {process,port,host}:
  WRITE offline pack JSON under anti_ai_hacker/data/ (e.g. live_signatures/ or extend dynamic_patterns schema)
  LOAD from live_monitor instead of/in addition to hardcoded tuples
  SPLIT severity: shadow_ai_inventory vs malicious_agent
IF implement_later == patterns_folder_entry AND signal == prompt:
  WRITE anti_ai_hacker/data/dynamic_patterns/<id>.json TrafficSample fixtures
IF implement_later == new_module:
  ADD helper for combo heuristics / bind-address check
IF implement_later in {skip_nids, skip, commercial_eval_only, taxonomy_tag_only}:
  DO NOT change live_monitor runtime in this pass (taxonomy tags optional metadata in pack)
```

## SKIP / NOTHING-BURGER (bots ignore for tray)

- Archived LLM Guard / Rebuff / dormant Vigil
- Elastic LLM-as-triage rules (ELv2)
- PromptIntel Enterprise-gated hashes
- Payload dump sites as feeds
- ATLAS/NIST/CISA/ENISA as IOC sources
- Low-confidence ThreatDefence legitimate API rows as blocklist
- AGPL EdgeDisco vendoring
- X/Twitter API for this pass: billing scope missing (`developer.billing.write`) — no posts ingested (reconfirmed 2026-12-08 daytime)

## Related store files

- `/cursor/stores/bc-4c405f9b-74ca-48d6-b82a-11d58b52729a/docs/live-threat-monitor.md`
