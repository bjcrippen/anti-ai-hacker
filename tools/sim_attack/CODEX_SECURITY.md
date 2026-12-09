# Optional: `@openai/codex-security` (Daybreak / Defense Factory)

**Not required** to run `python -m tools.sim_attack`. Documented here for
future Blue/Red *defense* workflows only.

## What it is

npm package [`@openai/codex-security`](https://www.npmjs.com/package/@openai/codex-security)
(`cs` / `codex-security`) — TypeScript SDK + CLI that **scans a repository**
for vulnerabilities (Defense Factory style). It validates findings, can
propose patches, and exports SARIF/JSON/CSV.

Upstream: https://github.com/openai/codex-security

It is **not** a fake-hack emitter and does **not** replace this harness’s
live-signature canaries.

## Daybreak access gap

- [Daybreak Red Team](https://openai.com/daybreak/red-team/) is **approved
  Trusted Access / early access** — not a free downloadable attacker kit.
- Some Codex Security requests require
  [Trusted Access for Cyber](https://chatgpt.com/cyber).
- **GPT-Red** remains internal / unreleased.

Local sim-attack canaries run fully offline against
`anti_ai_hacker/data/live_signatures/` without any of the above.

## Optional install (developer machine)

Requires Node.js 22.13+ (or 24/26) and Python 3.10+.

```bash
# CLI (global)
npm install --global @openai/codex-security

# or one-shot
npx @openai/codex-security --help

# Auth (interactive ChatGPT login; CI uses OPENAI_API_KEY / CODEX_API_KEY)
cs login

# Scan this repo (defense scan — not sim-attack)
cs scan .
```

Do not add `@openai/codex-security` as a hard runtime dependency of Anti AI
Hacker; keep it optional for operators who already have Trusted Access.

## Suggested future wiring (out of scope here)

1. Keep `tools/sim_attack` for **detection-path** canaries (LiveThreatMonitor).
2. Optionally run `cs scan` in CI as a **code-defense** check once auth is
   available — orthogonal to host-signal fixtures.
3. Never vendor third-party “codex-attack” / real exploit kits.
