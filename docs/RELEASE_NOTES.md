# Release notes

## 0.1.28 — Native Windows Setup.exe installer

**Reason for this update:** Ship a double-clickable Inno Setup installer so
Windows installs no longer depend on a `.ps1` file association.

### Installer

- New **`AntiAIHacker-Demo-Setup.exe`** / **`AntiAIHacker-Personal-Setup.exe`**
  (Inno Setup 6) with the standard Windows progress bar.
- Setup creates `%LOCALAPPDATA%\Programs\AntiAIHackerDemo\` (or
  `AntiAIHackerPersonal\`), Start Menu shortcut, and uninstall entry.
- Install-time miss-telemetry consent page (2 PM Pacific schedule;
  quarantine/delete after confirm; deny does not block install).
- GitHub Release still attaches the raw `AntiAIHacker-Demo.exe` for the
  in-app updater; Setup.exe is the recommended first-install path.
- `install.ps1` marked deprecated (dev fallback copy only).

- Packaging DisplayVersion / `__version__`: **0.1.28**.

## 0.1.27 — Updater apply harden (post-0.1.25 / #81 follow-on)

**Reason for this update:** Ship Demo EXE with updater apply-ordering (#81)
plus copy/logging hardenings after post-publish / live update halt diagnosis
(0.1.24→0.1.26 helper never armed; silent `copy >nul` hid placement failures).

### Updater

- Keep apply helper arm-before-self-exit ordering from #81.
- `_apply_update.cmd` logs to `_apply_update.log`, checks `errorlevel` on
  `copy`, and skips relaunch on copy failure.
- Install progress UI no longer claims “Installing…” before the helper is
  armed.

- Packaging DisplayVersion / `__version__`: **0.1.27**.

## 0.1.26 — Status tip layout (banner / about / preview)

**Reason for this update:** Ship Status tip UI after **0.1.25** (#75 already
published): DEMO MODE banner at top (#77), preview-aligned layout with navy
about, trial, summary, dual lists, report, pinned buttons, Misses/slips
chevron collapse, slate+teal theme (#78), and local-mirror line in about (#79).

### Status window (#77 / #78 / #79)

- **DEMO MODE** banner packs at the **top** of the Status body (above brand
  header); order restored when leaving Compact.
- Brand + version header; **navy about** strip under brand (includes **local
  mirror** authority mention).
- Trial banner, summary counters, dual lists, report section, and **pinned**
  bottom action bar retained from the preview layout.
- **Misses and slips** chevron collapse (default collapsed) + slate+teal
  Status chrome from #75 stay on tip.

- Packaging DisplayVersion / `__version__`: **0.1.26**.

## 0.1.25 — Status Misses/slips collapse + pinned bar

**Reason for this update:** Ship Status usability from #75 on tip after
**0.1.24**: collapsible Misses and slips, pinned action bar, fuller slate+teal
theme tokens.

### Status window (#75)

- **Misses and slips** section uses a triangle chevron (`▶` / `▼`); **collapsed
  by default** to save vertical space in small windows.
- Bottom button bar (Refresh / Get Help / Compact) is **pinned** with
  `pack(side=BOTTOM)` so it stays visible when content expands or the window
  is short; a themed separator sits above the bar.
- Slate+teal theme (#44 tokens) extended to SectionToggle, ActionBar,
  scrollbar, separator, Labelframe borders, and surface secondary buttons;
  Accent Refresh and list selection remain `#0f766e`.

- Packaging DisplayVersion / `__version__`: **0.1.25**.

## 0.1.24 — Mission + tip visuals / hardening

**Purpose:** Main attempt is to identify AI hacking threats, send them to my AI
team to address, solve, and update.

Wider adoption means more people running the software, which gives the AI more
real-world threat data — and that strengthens protections for everyone.

**Reason for this update:** Publish **0.1.24** after bundled **0.1.23** (#69).
Ships tip contents from `main`: refined UI/theme, new icons, Status
second-screen (#72), Close-under-heavy-tray-load / accidental tray Exit fix
(#74), and red-team hardening from #73.

### Visual package (on tip; included in this release)

- Status theme tokens in `anti_ai_hacker/ui/theme.py` (#44).
- Refined preview tray via `anti_ai_hacker/ui/icon_factory.py`
  `create_tray_glyph`: Concept A soft teal glow + muted faces + Concept B
  warm/cool visors + crisp ``DAI`` (**no eyes**).
- Demo packaging datas:
  `packaging/windows/defended-by-ai-icon.png`,
  `packaging/windows/tray-icon.png`,
  `packaging/windows/AntiAIHacker.ico`
  in `packaging/windows/anti_ai_hacker_demo.spec`, with hiddenimports
  `anti_ai_hacker.ui.theme`, `anti_ai_hacker.ui.icon_factory`,
  `anti_ai_hacker.ui.status_view`, `anti_ai_hacker.ui.support_dialog`
  (same theme/icon_factory pins on personal + non-demo specs).

### Stack

- Version pins (`__version__`, DisplayVersion, pyproject, packaging mirrors,
  test asserts).
- Based on `main` tip after #69 / 0.1.23 plus #70 / #72 / #73 / #74.

- Packaging DisplayVersion / `__version__`: **0.1.24**.

## 0.1.23 — Bundled tip demo (designer UI face)

**Reason for this update:** cut one clean public Windows demo EXE from main tip
so installs show the designer UI train as the visible face, and ship
Status theme (#44), tray Concept A+B+DAI (#47), single-instance lock (#68),
and Status open race / dual-Tk crash fix (#70).

### Designer UI as the release face

- Status theme tokens in `anti_ai_hacker/ui/theme.py` (#44) + themed Get Help /
  expired-trial dialogs (#45).
- Tray glyph via `anti_ai_hacker/ui/icon_factory.py` `create_tray_glyph`:
  Concept A soft glow + Concept B warm/cool visors, crisp ``DAI``, **no eyes**
  (#47 refined preview tray).
- Demo packaging datas (verified on tip; no packaging fix):
  `packaging/windows/defended-by-ai-icon.png`,
  `packaging/windows/tray-icon.png`,
  `packaging/windows/AntiAIHacker.ico`
  in `packaging/windows/anti_ai_hacker_demo.spec`, with hiddenimports
  `anti_ai_hacker.ui.theme`, `anti_ai_hacker.ui.icon_factory`,
  `anti_ai_hacker.ui.status_view`, `anti_ai_hacker.ui.support_dialog`.
- Fresh `AntiAIHacker-Demo.exe` so DisplayVersion / Status about read **0.1.23**.

### Tip since 0.1.22

- Global newest-wins single-instance lock (#68): one tray total; newer version
  gracefully evicts older before holding the lock.
- StatusWindow.open race / dual-Tk `tcl86t` crash fix (#70): concurrent Open
  Status lifts the existing root instead of creating a second Tk.
- Synthetic live-signature sim-attack harness + AAH-targeted coverage expand
  (#66 / #67) for the lab loop (not personal EXE).

- Packaging DisplayVersion / `__version__`: **0.1.23**.

## 0.1.22 — Daily 2 PM prior-queue signature pack

**Reason for this update:** land remaining high-value Dec 8–9 prior-queue
host/file/process/UA/port markers into LiveThreatMonitor offline packs and
ship the America/Los_Angeles 2:00 PM Pacific daily demo version bump.

### Live signature gap fill (2 PM)

- New pack `anti_ai_hacker/data/live_signatures/intel_gap_fill_2026_12_09_2pm.json`.
- PentestCode paths/process/UA; `/opt/gh0st/` + HermesWebUI:8878 + CARBONATO
  canaries; `rentry.co/openclaw`; `artx5v`; Café `service:artex` +
  `/api/auth/status`; campaign domains (`xcai.pro`/…); `artex-egress-probe` /
  `artex_mcp_` / `X-Artex-Auth`; HexStrike:8888 + RedAmon + ARTEX MITM:8788.
- Deferred: bare `/api/health`, SSH username dictionary / ArtexProbe accounts
  (no account-inventory field), skip_nids IP/EDL, bare hermes / Docker 2375.

- Packaging DisplayVersion / `__version__`: **0.1.22**.

## 0.1.21 — Designer UI confirmation demo

**Reason for this update:** publish a fresh Windows demo EXE from main tip so
installs clearly carry the designer UI train (Status theme, themed Get Help /
expired-trial dialogs, tray Concept A+B + DAI).

### Designer UI on tip

- Status theme tokens (`ui/theme.py`) + themed Get Help / after-open /
  expired-trial Status (#44 / #45).
- Tray 16/32 glyph: soft teal aura, shaded shield, muted facing faces with
  warm/cool visors, teal cool rim, crisp ``DAI`` (#47).
- Packaging datas already include brand/tray PNG+ICO; demo/personal specs
  hiddenimport ``theme``, ``icon_factory``, ``support_dialog``, and
  ``status_view``.

- Packaging DisplayVersion / `__version__`: **0.1.21**.

## 0.1.20 — Close freeze + silent update install

**Reason for this update:** ship the chrome Close / dialog freeze fix (#57)
and hide the update-install helper console flash (#58) as the next public
Windows demo.

### Close-button freeze fix

- Status window Close/destroy and dialog teardown marshal onto the UI thread.
- Start-on-Login / Live toggles and Status refresh no longer block the tray
  or leave orphan Tk mainloops; PowerShell shortcut writes are timed out.
- Updater progress pop-up honors WM_DELETE_WINDOW.

### Hide update-install console flash

- `CREATE_NO_WINDOW` (and Hidden PowerShell) for apply_update, tasklist/
  taskkill, and Defender exclusion helpers so confirm→install no longer
  flashes a console on normal exit.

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

**Reason for this update:** ship the dedicated updater progress window (#54)
on top of the 0.1.17 usability/design train so demo installs show download
and install progress only when a newer release is available.

### Updater progress pop-up

- New `ui/update_progress.py`: Tk progress window gated on `is_newer` /
  `result.newer` (up-to-date checks never open it).
- Chunked download reports progress; install path ends with graceful
  shutdown + relaunch via `apply_update_and_restart`.
- Tray install uses `install_update_with_progress`.
- Packaging specs / local-mirror key lists include `update_progress`.
- Tests: `tests/test_update_progress.py`.

- Packaging DisplayVersion / `__version__`: **0.1.18**.

## 0.1.17 — Usability train + miss triage + merge gate

**Reason for this update:** ship the post-0.1.15 usability/design stack, miss
telemetry triage bot, session-presence merge gate, and supporting CI bots as
the next public demo (patch jumps 0.1.15 → **0.1.17**; no 0.1.16 tag).

### Project merge gate (session presence + allow-on-undetectable)

- `anti_ai_hacker.bots.pc_online_gate`: Cursor Project session / Desktop /
  owner statement = positive **online**; empty self-hosted workers abstain;
  Cloud `ANTI_AI_HACKER_USER_PC_ONLINE` ignored.
- Undetectable presence and cloud-unreachable mirror **allow** CI-green
  merges/builds (fall through); positive mirror `diverged` still blocks.
- Owner PC sync helper: `packaging/windows/Sync-LocalMirror.ps1` (chat session
  alone cannot sync `%LOCALAPPDATA%\AntiAIHacker\local_mirror\`).
- Docs: `docs/local-mirror-pc-online-gate.md`; `--probe` on local_mirror CLI.
- Local-mirror PowerShell hardened for Windows PowerShell 5.1.

### Status visual theme + tray clarity (usability design)

- Shared `ui/theme.py` (slate/teal tokens, spacing, clam ttk Style).
- Status window: brand title hierarchy, listbox contrast, accent Refresh,
  even padding — matches approved preview
  (`media/status-theme-preview-target1.png`).
- Get Help / after-open note + expired-trial Status use the same theme;
  About banner padding tightened so summary metrics scan first.
- Tray: 16/32 glyph uses soft teal aura, shaded source shield, muted
  shrunk original facing faces with warm/cool visor bars, teal cool rim,
  and crisp ``DAI`` caption.

### Docs drift CI (usability-tied)

- Permanent gate: `tools/check_docs_drift.py` + `.github/workflows/docs-drift.yml`.
- Fails when docs/disclaimers drift from shipped features (confirm-gated
  quarantine/delete, local mirror, **2 PM Pacific** minor schedule, no optional X).
- Aligns Status / consent / install / demo / bots copy with those truths so the
  gate starts green.

### Miss Telemetry Triage Bot (export → research queue)

**Reason:** close the export → research-queue gap so consented miss/FP/FN rows
become durable major/minor research work items — without silent product merges.

- New module: `anti_ai_hacker/bots/miss_triage.py` (Miss Telemetry Triage Bot).
- Durable queue: `%LOCALAPPDATA%\AntiAIHacker\logs\miss_research_queue.jsonl`
  (Linux/macOS: `~/.anti_ai_hacker/logs/miss_research_queue.jsonl`).
- CLI: `--triage-miss-telemetry` and `--miss-inbox PATH` (Project
  `internal/miss-telemetry/inbox.jsonl` / export bundle).
- Wired into `--process-feedback` miss_research actions, `--once`, and the
  bot scheduler (idempotent enqueue).
- Research note stubs under `proposals/miss-research/`; `implement_later` tags
  for daytime research. **No silent product merges.**
- Tests: `tests/test_miss_triage.py`.

### Containment labeled action chooser

- Threat containment step-1 UI uses labeled **Quarantine** / **Delete** /
  **Ignore** buttons instead of Yes/No/Cancel (so No cannot mean Delete).
  Dedicated quarantine/delete confirms unchanged.

### Disclaimer accuracy (usability)

- Align Status / install / consent / demo copy with shipped features: live
  threat-intel cross-ref, quarantine/delete containment (confirm only; never
  silent), local mirror authority, private personal vs public demo builds.
- Schedule language: minor miss track is **2 PM Pacific** (not stale 5 PM).

### Supporting bots / publish gates

- Release smoke bot gates Demo publish.
- PR dependency vulnerability scan; light supply-chain watcher.
- Personal Windows EXE on-demand only (not tandem with every demo).
- Rebuild/update confirm when PC online for updates.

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

**Reason for this update:** when Live Threat Monitor (or research-backed installs)
identifies an **installed** payload on the host, offer permission-gated
quarantine or delete — never silent remediation.

- New modules: `ui/containment.py`, `ui/containment_candidates.py`,
  `ui/containment_prompt.py`.
- Detect → clear description → user chooses Quarantine / Delete / Ignore →
  dedicated confirm → act.
- **Quarantine:** move into `%LOCALAPPDATA%\AntiAIHacker\quarantine` (override
  `ANTI_AI_HACKER_QUARANTINE`) + JSON manifest (original path, SHA-256, threat
  id, timestamp); restore helper included.
- **Delete:** separate, harder confirmation distinct from quarantine consent.
- Inventory-only / network / TEMP / credential-watch hits do **not** auto-offer.
- Packaging DisplayVersion / `__version__`: **0.1.12**.

## Unreleased — Live monitor miss / FP / FN telemetry

- **Local mirror authority (owner PC):** `%LOCALAPPDATA%\AntiAIHacker\local_mirror\` backup of key repo/runtime files + EXE digests (`C:\dist`); `Initialize-LocalMirror.ps1` / `Compare-LocalMirror.ps1`; GitHub `main` cross-check; local wins unless match or explicit approval. Gate API: `authority_allows_remote_apply` (extends AAHP-44 stub).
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
