# xAI API — intelligence layer

Anti AI Hacker keeps **Project / GitHub Actions / Agent SDK hosting** as the
control plane (timers, workspace, builds, viability, auto-merge). The **xAI API**
is the intelligence layer for:

- **Community Intel Responder** (issue / discussion replies)
- **Daytime threat research**
- **Miss telemetry analysis**

Owner credential setup lives in the Project Library (private owner checklist),
not in release notes.

## Client (stdlib)

Module: `anti_ai_hacker.intelligence.grok_client`  
Endpoint: `POST /chat/completions` (OpenAI-compatible).

## CLI examples

```bash
# Research cycle with optional enrichment
python -m anti_ai_hacker.bots --research-once
python -m anti_ai_hacker.bots --research-once --no-grok

# Free-text daytime intel analysis
python -m anti_ai_hacker.bots --analyze-intel "Public note: new agent CLI marker fooagent"

# Approved miss rows → advisory analysis
python -m anti_ai_hacker.bots --analyze-miss-telemetry
```

## Safety

- No API credentials in git, logs, or PR / release text.
- CIR disclosure and no-product-merge rules are unchanged.
- Research / miss analysis output is **advisory** — viability + auto-merge gates still apply before shipping.
