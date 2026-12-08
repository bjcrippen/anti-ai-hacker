# Release notes

## 0.1.9 — Offline live signature pack

- LiveThreatMonitor loads curated offline packs from `anti_ai_hacker/data/live_signatures/` (merged with the 0.1.8 built-in baseline).
- Widens process/port/host coverage for shadow-AI inventory vs malicious-agent severity (community-derived; legitimate LLM APIs stay inventory-only, not a blocklist).
- Adds named file IOC watches (e.g. `thinking_robot_log.txt`), script-host∩LLM-API combo heuristic, non-loopback AI-port exposure elevation, and noisy-port gating (5000/8080/5001 require a concurrent AI/agent process).
- Seeds `data/dynamic_patterns/` with inert eval fixtures (prompt-injection / jailbreak / markdown-exfil shapes).
- Packaging DisplayVersion / `__version__`: **0.1.9**.

## 0.1.8 — Live Threat Monitor

- **Live Threat Monitor** runs in the tray (default **ON**, toggle from the tray menu).
- Watches pragmatic host signals relevant to AI-driven tooling:
  - suspicious process / agent CLI name matches (e.g. `ollama`, `aider`, `autogpt`)
  - mtime / new-path changes under a few sensitive directories (`.ssh`, `.aws`, …)
  - local AI-tooling listen ports and process cmdlines that reference common LLM API hosts
- Hits appear in the status store / Status window as `live_*` events with per-category counts — **distinct** from the synthetic **EvalMonitor** lab loop.
- **Detection + surface only** — no auto-quarantine or kill.
- Demo builds keep synthetic eval (and preloaded demo scores) for lab metrics; copy no longer claims “synthetic-only / no host monitoring” for the tray path.
- Packaging DisplayVersion / `__version__`: **0.1.8**.

## 0.1.7

- Status window version badge (demo: `v0.1.7-demo-windows`; packaging: `v0.1.7`).
- Scrubbed user-facing “personal edition” wording; research/update bots always on.
