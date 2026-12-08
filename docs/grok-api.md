# xAI Grok API — intelligence layer

Anti AI Hacker keeps **Project / GitHub Actions / Agent SDK hosting** as the
control plane (timers, workspace, builds, viability, auto-merge). The **xAI
Grok API** is the optional **model** backend for analysis and richer replies.

Never hardcode API keys. Use secret name **`XAI_API_KEY`** everywhere.

## What each bot gains

| Bot / path | Without `XAI_API_KEY` | With `XAI_API_KEY` |
| --- | --- | --- |
| **Community Intel Responder (Actions)** | Rule-based classify + template replies (AI disclosure always on) | Grok writes knowledge-grounded issue/discussion replies; templates remain fallback; owner-contact path stays fixed |
| **Community Intel Responder (Agent SDK)** | Hosted `grok-4.7` via Grok Build Agent SDK billing (separate from prepaid Console key) | Same hosted model; raw `api.x.ai` prepaid key is for Actions / scripts, not required for SDK hosting |
| **Daytime threat research** (`research_bot` / `--analyze-intel`) | Catalog stand-ins + proposal drafts only | Optional Grok enrichment of markers / free-text intel JSON analysis |
| **Miss telemetry analysis** (`--analyze-miss-telemetry`) | Export pending approved rows only | Grok batch analysis of research-eligible miss/FP/FN rows (advisory markers) |

Project infra **unchanged**: daytime research timers, 5 PM build, viability checks, and auto-merge policy stay on Grok Build / Actions.

## Get a key (owner)

1. Open [console.x.ai](https://console.x.ai) and sign in.
2. Add **prepaid credits** (requests fail when credits are empty with the default soft limit).
3. Create an API key (Console → API Keys). Copy once; treat as a password.
4. Optional: restrict the key with ACL (`api-key:endpoint:*`, `api-key:model:*`) and rate caps.

Docs: [xAI introduction](https://docs.x.ai/docs/introduction), [models](https://docs.x.ai/docs/models).

## Setup: GitHub Actions secret

Required for CIR Actions replies and any workflow that calls the client.

1. Repo → **Settings** → **Secrets and variables** → **Actions**.
2. **New repository secret**
   - Name: `XAI_API_KEY` (exact)
   - Value: the Console API key
3. Optional repo **variable** `XAI_MODEL` (default `grok-4.7`).
4. Re-run **Community Intel Responder** or open a test issue to confirm.

The CIR workflow maps `secrets.XAI_API_KEY` into the job env. When the secret is
missing, CIR still runs with templates (no hard failure).

## Setup: Project / Cloud Agent Environment secret

For daytime research agents and miss analysis scripts running in Cursor / Grok
Build Cloud Agents:

1. Open [Cursor Dashboard → Cloud Agents → Environments](https://cursor.com/dashboard/cloud-agents/environments)
   for this Project’s environment.
2. Add secret **`XAI_API_KEY`** (same name; never paste into chat).
3. Rebuild / restart the environment if needed so new secrets are injected.
4. Confirm with:

```bash
python -m anti_ai_hacker.bots --print-paths
# "grok_available": true when the secret is bound
```

Published Grok Build **apps** (if any) would use Dashboard Secrets +
`bind-app-secrets` for the same env var name; this tray product does not require
an app bind for CIR/research.

## Client (stdlib)

| Env | Purpose |
| --- | --- |
| `XAI_API_KEY` | Bearer token (required for LLM path) |
| `XAI_API_BASE` | Default `https://api.x.ai/v1` |
| `XAI_MODEL` | Default `grok-4.7` |

Module: `anti_ai_hacker.intelligence.grok_client`  
Endpoint: `POST /chat/completions` (OpenAI-compatible).

## CLI examples

```bash
# Research cycle with optional Grok enrichment
python -m anti_ai_hacker.bots --research-once
python -m anti_ai_hacker.bots --research-once --no-grok

# Free-text daytime intel analysis
python -m anti_ai_hacker.bots --analyze-intel "Public note: new agent CLI marker fooagent"

# Approved miss rows → Grok advisory analysis
python -m anti_ai_hacker.bots --analyze-miss-telemetry
```

## Safety

- No keys in git, logs, or PR text.
- CIR disclosure and no-product-merge rules are unchanged.
- Research/miss analysis output is **advisory** — viability + auto-merge gates still apply before shipping.
