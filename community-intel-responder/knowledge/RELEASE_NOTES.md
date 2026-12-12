# Release notes

## 0.1.28 — Native Windows Setup.exe installer

**Reason for this update:** Double-clickable Inno Setup installer replaces the
`.ps1` install path for end users.

- `AntiAIHacker-Demo-Setup.exe` / `AntiAIHacker-Personal-Setup.exe` with
  Windows progress bar; default under `%LOCALAPPDATA%\Programs\…`.
- Raw PyInstaller EXE still attached for in-app updater.
- `install.ps1` deprecated (dev fallback only).

- Packaging DisplayVersion / `__version__`: **0.1.28**.

## 0.1.27 — Updater apply harden (post-0.1.25 / #81 follow-on)

**Reason for this update:** Demo EXE with #81 apply-ordering plus copy/log
hardenings after post-publish / live update halt (helper never armed; silent
`copy >nul`).

- Packaging DisplayVersion / `__version__`: **0.1.27**.

## 0.1.26 — Status tip layout (banner / about / preview)

**Reason for this update:** Status tip after 0.1.25 (#75 published) — DEMO MODE
banner at top (#77), preview layout with navy about + local mirror (#78/#79),
trial/summary/dual lists/report, pinned buttons, Misses/slips chevron,
slate+teal theme.

- Packaging DisplayVersion / `__version__`: **0.1.26**.

## 0.1.25 — Status Misses/slips collapse + pinned bar

**Reason for this update:** Status usability #75 after 0.1.24 — Misses and
slips chevron collapse (default collapsed), pinned bottom action bar, fuller
slate+teal theme tokens on Status chrome.

- Packaging DisplayVersion / `__version__`: **0.1.25**.

## 0.1.24 — Mission + tip visuals / hardening

**Purpose:** Main attempt is to identify AI hacking threats, send them to my AI
team to address, solve, and update.

Wider adoption means more people running the software, which gives the AI more
real-world threat data — and that strengthens protections for everyone.

**Reason for this update:** Publish 0.1.24 after 0.1.23 (#69). Ships refined
UI, new icons (Status theme #44 + tray Concept A/B+DAI), Status second-screen
(#72), Close-under-tray-load / accidental Exit fix (#74), and red-team
hardening from #73.

- Datas: `packaging/windows/defended-by-ai-icon.png`,
  `packaging/windows/tray-icon.png`, `packaging/windows/AntiAIHacker.ico`;
  modules `theme.py` + `icon_factory.py`.
- Version pins; based on `main` after #69 + #70/#72/#73/#74.
- Packaging DisplayVersion / `__version__`: **0.1.24**.

## 0.1.23 — Bundled tip demo (designer UI face)

**Reason for this update:** one clean public demo EXE from tip with designer UI
face — Status theme (#44), tray Concept A+B+DAI (#47), single-instance lock
(#68), Status open race fix (#70). Datas:
`packaging/windows/defended-by-ai-icon.png`,
`packaging/windows/tray-icon.png`,
`packaging/windows/AntiAIHacker.ico`; modules `theme.py` + `icon_factory.py`.

- Packaging DisplayVersion / `__version__`: **0.1.23**.

## 0.1.22 — Daily 2 PM prior-queue signature pack

**Reason for this update:** encode remaining Dec 8–9 prior-queue LiveThreatMonitor
markers and bump the America/Los_Angeles 2:00 PM Pacific daily demo version.

- New pack `intel_gap_fill_2026_12_09_2pm.json` (PentestCode/GH0ST/HermesWebUI,
  OpenClaw rentry lure, artx5v/Café/Securonix domains, HexStrike/RedAmon/8788).
- Packaging DisplayVersion / `__version__`: **0.1.22**.

## 0.1.21 — Designer UI confirmation demo

**Reason for this update:** publish a fresh Windows demo EXE from tip with the
designer UI train (Status theme, themed Get Help/expired dialogs, tray A+B+DAI).

- Status theme + themed Get Help / expired-trial Status (#44 / #45).
- Tray 16/32 glyph Concept A+B + DAI (#47).
- Packaging DisplayVersion / `__version__`: **0.1.21**.

## 0.1.20 — Close freeze + silent update install

**Reason for this update:** ship the Close/dialog freeze fix and hide the
update-install helper console flash as the next public Windows demo.

- Status/dialog Close marshaled to the UI thread; tray toggles offloaded;
  updater progress honors WM_DELETE_WINDOW.
- Update-install helpers use CREATE_NO_WINDOW / Hidden PowerShell (no flash).
- Packaging DisplayVersion / `__version__`: **0.1.20**.

## 0.1.19 — First-boot Windows Defender exclusion

**Reason for this update:** add a one-time first-launch Windows Defender
self-exclusion for the installed Anti AI Hacker EXE (install dir + process),
so Defender does not interfere with the product, without re-prompting every start.

### First-boot Defender self-exclusion

- New `ui/defender_exclusion.py`: once per machine (flag
  `%LOCALAPPDATA%\AntiAIHacker\defender_exclusion.json`).
- Detects frozen install dir + EXE; `Add-MpPreference` for `ExclusionPath` +
  `ExclusionProcess` scoped to this app only; no-op when already excluded.
- Non-elevated: one-shot UAC elevate helper, or clear skip message (non-blocking).
- Wired after install-time miss-telemetry consent in tray startup; Windows-only.
- `install.ps1` best-effort applies the same exclusions when possible and writes
  the flag so first launch does not double-prompt.
- Packaging hiddenimports + local-mirror key lists updated; tests included.

- Packaging DisplayVersion / `__version__`: **0.1.19**.


## 0.1.18 — Updater progress pop-up

**Reason for this update:** ship the dedicated updater progress window so
demo installs show download/install progress only when a newer release is
available.

- `ui/update_progress.py` gated on newer-release checks; tray install uses
  progress + graceful relaunch.
- Packaging DisplayVersion / `__version__`: **0.1.18**.

## 0.1.17 — Usability train + miss triage + merge gate

**Reason for this update:** ship the post-0.1.15 usability/design stack, miss
telemetry triage bot, session-presence merge gate, and supporting CI bots as
the next public demo (patch jumps 0.1.15 → **0.1.17**; no 0.1.16 tag).

### Docs drift CI (usability-tied)

- Permanent gate: `tools/check_docs_drift.py` + `.github/workflows/docs-drift.yml`.
- Aligns consent / bots knowledge copy with **2 PM Pacific** and confirm-gated
  containment so the usability docs-drift check stays green.

### Miss Telemetry Triage Bot (export → research queue)

- Miss/FP/FN export → `miss_research_queue.jsonl` via `--triage-miss-telemetry`
  (optional `--miss-inbox`). No silent product merges. Major/minor tracks.

### Disclaimer accuracy (usability)

- Align Status / install / consent / demo copy with shipped features: live
  threat-intel cross-ref, quarantine/delete containment (confirm only; never
  silent), local mirror authority, private personal vs public demo builds.
- Schedule language: minor miss track is **2 PM Pacific** (not stale 5 PM).

- Packaging DisplayVersion / `__version__`: **0.1.17**.

## 0.1.15 — Visible Check for updates dialogs when Tk root fails

**Reason for this update:** Manual **Check for updates** (and other shared
outcome dialogs) could silently skip the messagebox when transient Tk root
creation failed after the `#31` `user_feedback` helpers — leaving users with
no visible result.

- `show_outcome` still calls `messagebox` when `tk_dialog_root()` fails.
- `prompt_update_check_result` parents via `_tk_dialog_root` again so the
  visible info/error dialogs are required and delivered.
- Regression: root-creation failure still surfaces info + error dialogs.
- Packaging DisplayVersion / `__version__`: **0.1.15**.

## 0.1.14 — Live threat-intel cross-ref before containment

**Reason for this update:** before quarantine/delete is offered for an
installed-payload Live Threat Monitor candidate, cross-reference NVD (CVE),
CISA KEV, and practical NIST/CISA advisory feeds; enrich confirmation UI with
matching ids + short titles; keep offline signature-pack ``intel_tags`` as
fallback when live lookup fails.

- New module: `ui/threat_intel_xref.py` (stdlib urllib; injectable HTTP for tests).
- Wired in `containment_prompt.run_containment_offer` **before** the offer UI.
- Pack schema: optional `intel_tags` (CVE/KEV/advisory) loaded by `live_signatures`.
- Research helpers prefer `cve:` / `kev:` / `advisory:` tags when known.
- Local mirror authority untouched (intel cache is separate).
- Tests: `tests/test_threat_intel_xref.py` with mocked NVD/KEV/CSAF (no network).
- Packaging DisplayVersion / `__version__`: **0.1.14**.

## 0.1.13 — App → bot feedback loop (errors + version sync)

**Reason for this update:** close the consented miss/error/version-mismatch
loop so exported telemetry can drive version-sync fixes and code-fix
proposals — with install-time consent and local-mirror authority before ship.

- Extended `miss_telemetry` labels: `error`, `version_mismatch` (same JSONL;
  install-time consent gate unchanged; **deny = local only; no network upload**).
- Helpers: `record_error_telemetry`, `record_version_mismatch`; updater logs
  authority mismatches and check failures locally.
- Bot ingest: `python -m anti_ai_hacker.bots --process-feedback`
  (`--apply-version-sync`, `--approve-remote`, `--ingest-export PATH`).
- Version sync: `tools/check_version_sync.py --fix` rewrites drifted pins.
- Local mirror gate: `authority_allows_remote_apply` / pending compare — mismatch
  → `needs_user_confirmation`, **no auto-ship**.
- Roles: GitHub Helper Bot relays only; Community Intel Responder Q&A only
  (no product merges).
- Packaging DisplayVersion / `__version__`: **0.1.13**.

## 0.1.12 — Threat containment (quarantine / delete with confirm)

- Installed-payload hits may **offer** quarantine (recoverable + manifest) or delete.
- **Never** acts without explicit user confirmation; quarantine and delete each have separate confirms.
- No silent remediation; network blocking still out of scope.
- Packaging DisplayVersion / `__version__`: **0.1.12**.

## Unreleased — Live monitor miss / FP / FN telemetry

- User/operator can **mark false positive / false negative** on live events (Status window) or **report a miss** (Status + tray). Not automatic/passive FP/FN detection.
- **Install-time / first-run consent** (`miss_consent.json` via `install.ps1` or tray). **Approve** → research-eligible with no per-miss prompts. **Deny → local only; does not block install or product use.**
- Structured rows append to local `logs/miss_telemetry.jsonl` with major/minor classification, `research_eligible`, and build track. No network upload from the app.
- CLI: `python -m anti_ai_hacker.bots --print-paths` includes miss + consent paths; `--export-miss-telemetry` dumps approved pending rows only.
- **Project status:** maintained by a **single developer** trying this out to see if it is a **viable approach**.
- **Community Intel Responder** (Agent SDK): answers GitHub issues/discussions from docs + research snapshots with an automated-AI disclosure; flags `research-queue` intel; routes `owner-contact` with an internal owner inbox alert.
- **xAI API** is the intelligence layer for Community Intel Responder, daytime threat research, and miss analysis.

## 0.1.11 — Signature-pack gap fill (sim FP + noon intel)

**Reason for this update:** close LiveThreatMonitor detection gaps from the 0.1.10 simulation pressure review and the 2026-12-08 noon research pass (`implement_later` host markers).

**Project status:** maintained by a **single developer** trying this out to see if it is a **viable approach**.

- New pack `anti_ai_hacker/data/live_signatures/intel_gap_fill_v1.json`.
- FP hygiene: token-boundary process match (`aider` no longer hits `raiderio`); tighten `zz*` to `zz`+digit / `zzorig` / `zz201_` / `zzartx`; MCP/agent config paths labeled `shadow_ai_inventory` (not AI-malware IOC).
- Noon intel markers: MMD ARTEX console ports 8787/8790/8890/5435 (malicious process/UA co-signal), Eye/Netskope/Sophos/S-RM UA+canary+path strings, Credenzo/MCPSec MCP config path inventory.
- Packaging DisplayVersion / `__version__`: **0.1.11**.
- Community contact: public GitHub issues (including **`owner-contact`** and **`research-queue`** templates); Community Intel Responder bot scaffolds under `community-intel-responder/`.
- **xAI API** is the intelligence layer for Community Intel Responder, daytime threat research, and miss analysis (PR #19).

### Source attribution (gap-fill set)

- **SRC-MMD-ARTEX-PACK** — MalwareMustDie ARTEX pack v1.1.7 (DRL-1.1) — https://github.com/unixfreaxjp/malwaremustdie/tree/master/etc/artex-stix-osquery-sigma-kql-snort-suricata-yara *(ports/UA/file; Suricata/IPs → skip_nids)*
- **SRC-EYE-ARTEX-IR** — Eye Research IR — https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/ *(UA/canary/file; domains/IPs → skip_nids)*
- **SRC-SOPHOS-ARTEX** — Sophos X-Ops — https://www.sophos.com/en-us/blog/artex-attackers-apply-agentic-ai *(iNNNN_*.ps1 + MARKER123/ARTX123)*
- **SRC-NETSKOPE-ARTEX-BEHAVIOR** — Netskope Threat Labs — https://threatlabs.netskope.com/blog/2026/11/artex-behavior-detection *(artex-selfupdate UA; burst → deferred)*
- **SRC-NETSKOPE-PHP2SHELL** — Netskope — https://threatlabs.netskope.com/blog/2026/11/artex_php2shell
- **SRC-SRM-ARTEX** — S-RM IR catalog — https://openattacks.ai/attacks/srm-artex-ir-host-artifacts-2026-11/ *(`/opt/artex/`, norma/0.4)*
- **SRC-CREDENZO** / **SRC-MCPSEC** / **SRC-AGUARA** / **SRC-SHADOW-MCP** — MCP client config path inventory
- **SRC-HUNTRESS-ARTEX** / **SRC-STRAND-ARTEX** / **SRC-BAWBEL-SCANNER** — FP tighten + inventory severity for prior markers

**Still deferred:** NIDS favicon/realm/IPs; SQL Agent job enum; Cairn `f%03d`/`h%03d`/`proj_%03d`; behavioral burst; prompt-body scanners beyond existing eval fixtures.

### Verification (build + simulation gap-fill)

- **Unit tests:** `python3 -m pytest -q` → **35 passed** (recorded on PR #11 / gap-fill viability; differs from 0.1.10’s **33 passed**).
- **Simulation verdict:** Prior full-corpus review was **PASSABLE** (`builtin_0_1_8` + `community_pack_v1` + `artex_aof_pack_v1`) with **0 MISS** on packed host signals and **2 non-blocking FPs** + **1 severity-label issue**. Gap-fill closed those recorded sim issues: `aider`⊂`raiderio`, bare `zz*` (`zz_notes.txt`), MCP well-known path malware wording → inventory.
- **Caught (gap-fill confirmations):** token-boundary process match; `zz`+digit / Sophos `iNNNN_*.ps1`; MCP path as `shadow_ai_inventory`; noon markers (MMD console ports with malicious co-signal, Eye/Netskope/Sophos/S-RM UA+canary+path).
- **Critical misses:** **none** reported for packed host signals in the pressure review that this release closes.
- **Expected coverage gaps (unchanged / deferred):** NIDS favicon/realm/IPs; SQL Agent job enum; Cairn naming shapes; behavioral burst; prompt-body scanners beyond existing eval fixtures.
- Evidence: PR #11 viability (`35 passed`); project store `docs/signature-pack-simulation-pressure-review.md` + `internal/signature-gap-fill-0-1-11.md`; pack tests `test_fp_hygiene_aider_zz_and_mcp_inventory` / `test_gap_fill_canaries_and_console_ports`.

## 0.1.10 — Daily ARTEX / AOF signature pack

**Reason for this update:** incorporate the daily community AI threat research findings into the LiveThreatMonitor offline signature packs (2026-12-08 America/Los_Angeles 5 PM build, early-authorized).

- New pack `anti_ai_hacker/data/live_signatures/artex_aof_pack_v1.json` stacked on the 0.1.9 community pack.
- ARTEX host markers: `artx_` / `zz*` file prefixes, UA substrings (`artex-auth-pentest`, `artex-verify-i`, …), intent-id combo (`anchor ∩ iNNNN`).
- Widens shadow-AI inventory (OpenClaw `:18789`, Splunk/MSFT local-LLM process names) and AOF malicious-agent process names (`cairn`, webshell/C2 name markers from FBI PSA).
- Well-known MCP/agent path substr watches; legitimate LLM API hosts remain inventory-only (never `hosts_malicious_agent`).
- Packaging DisplayVersion / `__version__`: **0.1.10**.

### Source attribution (today’s research set)

**Top P0 (coded):**
- **SRC-HUNTRESS-ARTEX** — Huntress, “Detecting ARTeX Intrusions” (2026-12-07) — https://www.huntress.com/blog/detecting-artex-intrusions
- **SRC-FBI-PSA-SI** — FBI IC3 PSA I-120526-PSA (2026-12-05) — https://www.ic3.gov/PSA/2026/PSA261205
- **SRC-FBI-ARTEX-FLASH** — FBI IC3 FLASH-20261113-001 (2026-11-13) — https://www.ic3.gov/CSA/2026/261113.pdf

**Also coded (detection_list_addition / patterns support):**
- **SRC-CISA-AOF** — CISA alert on agentic offensive frameworks (2026-11-30) — https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks *(framework process names; burst heuristic deferred)*
- **SRC-GTIG-ARTEX-FRIENDS** — Google Threat Intelligence / Mandiant blog — https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
- **SRC-WIZ-INTENT-IDS** — Wiz Research — https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn
- **SRC-STRAND-ARTEX** — Strand Intelligence — https://strandintelligence.com/blog/anatomy-of-artex-infrastructure-indicators-and-implications *(host path/name markers; favicon/realm → deferred skip_nids)*
- **SRC-MSFT-MACOS-AI-HUNT** — Microsoft Tech Community (MDE macOS local AI hunt) — https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/hunting-local-ai-tools-on-macos-with-microsoft-defender-for-endpoint/4536965
- **SRC-SPLUNK-LOCAL-LLM** — Splunk security_content detection — https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_local_llm_framework_execution.yml
- **SRC-UHLMANN-MDE-SHADOW-AI** — David Uhlmann blog (2026-12-03) — https://daviduhlmann.cloud/blog/tracking-shadow-ai-with-microsoft-defender-for-endpoint/ *(process widen; MDE table deferred)*
- **SRC-BAWBEL-SCANNER** — bawbel/scanner + AVE project — https://github.com/bawbel/scanner *(`.well-known/mcp.json` path markers; full scanner deferred)*
- **SRC-REDDIT-LLM-HONEYPOT** — r/ollama discussion (probe paths / well-known manifests) — https://www.reddit.com/r/ollama/comments/1sff7i0/30_days_of_an_llm_honeypot/

**Deferred this build (tagged, not coded into runtime packs):**
- **SRC-SPLUNK-PROMPTFLUX** — Splunk story — https://research.splunk.com/stories/promptflux/ — covered by prior GTIG/DFIR encodings; combo already in 0.1.9
- **SRC-AVE-STANDARD** — https://github.com/bawbel/ave / https://aveproject.org — `taxonomy_tag_only`
- **SRC-AGENTSEAL** — https://github.com/AgentSeal/agentseal — `commercial_eval_only` (FSL)
- **SRC-NIST-COSIS** — https://csrc.nist.gov/projects/cosis — `taxonomy_tag_only`

### Verification (build + full-corpus simulation)

- **Unit tests:** `python3 -m pytest` → **33 passed**.
- **Simulation verdict:** **PASSABLE** (full-corpus pressure review of `builtin_0_1_8` + `community_pack_v1` + `artex_aof_pack_v1`).
- **Caught:** ARTEX / FBI PSA / FBI Flash host markers and other packed malicious_agent / inventory TPs (21/21 ARTEX/AOF TP fixtures); legit LLM APIs stay inventory-only.
- **Critical misses:** **none** (0 MISS / SEVERITY_WRONG on packed host signals).
- **Non-blocking FPs (2):** `aider`⊂`raiderio` (pre-existing 0.1.8 baseline substring); broad `zz*` file-prefix under TEMP/Public watch dirs. One additional severity-label issue (MCP well-known path wording) is non-blocking.
- **Expected coverage gaps:** NIDS (favicon/realm/Suricata), prompt/body injection, SQL Agent `zz201_*`, skill-file / burst modules, taxonomy-only / commercial-eval rows — deferred by design, not regressions.
- Evidence: project store `docs/signature-pack-simulation-pressure-review.md` (fixture scorecard 33 pass / 0 miss / 2 FP).

## 0.1.9 — Offline live signature pack

- LiveThreatMonitor loads curated offline packs from `anti_ai_hacker/data/live_signatures/` (merged with the 0.1.8 built-in baseline).
- Widens process/port/host coverage for shadow-AI inventory vs malicious-agent severity (community-derived; legitimate LLM APIs stay inventory-only, not a blocklist).
- Adds named file IOC watches (e.g. `thinking_robot_log.txt`), script-host∩LLM-API combo heuristic, non-loopback AI-port exposure elevation, and noisy-port gating (5000/8080/5001 require a concurrent AI/agent process).
- Seeds `data/dynamic_patterns/` with inert eval fixtures (prompt-injection / jailbreak / markdown-exfil shapes).
- Packaging DisplayVersion / `__version__`: **0.1.9**.
- **Landed with 0.1.10** via stacked merge to `main`. Combined pack verification (33 pytest passed; simulation **PASSABLE**; research attribution for the 15 daytime sources) is recorded under **0.1.10** above.

## 0.1.8 — Live Threat Monitor

- **Live Threat Monitor** runs in the tray (default **ON**, toggle from the tray menu).
- Watches pragmatic host signals relevant to AI-driven tooling:
  - suspicious process / agent CLI name matches (e.g. `ollama`, `aider`, `autogpt`)
  - mtime / new-path changes under a few sensitive directories (`.ssh`, `.aws`, …)
  - local AI-tooling listen ports and process cmdlines that reference common LLM API hosts
- Hits appear in the status store / Status window as `live_*` events with per-category counts — **distinct** from the synthetic **EvalMonitor** lab loop.
- **Detection + surface only** — no auto-quarantine or kill *(as of 0.1.8; permission-gated quarantine/delete landed in 0.1.12; live threat-intel cross-ref before offer in 0.1.14)*.
- Demo builds keep synthetic eval (and preloaded demo scores) for lab metrics; copy no longer claims “synthetic-only / no host monitoring” for the tray path.
- Packaging DisplayVersion / `__version__`: **0.1.8**.

## 0.1.7

- Status window version badge (demo: `v0.1.7-demo-windows`; packaging: `v0.1.7`).
- Scrubbed user-facing “personal edition” wording; research/update bots always on.
