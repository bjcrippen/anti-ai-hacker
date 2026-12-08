# Community Intel Responder

Standalone community bot (Agent SDK project: `community-intel-responder/`).

**Display name:** Community Intel Responder  

## Behavior

- Monitors GitHub **issues** and **discussions** on `bjcrippen/anti-ai-hacker`
- Answers informational questions from repo docs + a snapshot of Project store research notes
- **Every public reply** discloses it is an **automated AI response**, not a human
- Threat/intel submissions → label **`research-queue`** (daytime research handoff)
- Genuine owner-contact requests → label **`owner-contact`** + internal alert on `[Internal] Owner contact inbox`
- Does **not** merge PRs or change product application code

## Labels / templates

| Label | Template | Purpose |
| --- | --- | --- |
| `owner-contact` | Owner contact | Public human-owner ask |
| `research-queue` | Threat / intel report | Daytime research tagging queue |
| `owner-contact-inbox` | (bot-managed issue) | Internal owner alerts only |

Public contact channel documented in-repo: **GitHub issues** (also used by in-app Get Help). No separate private email is published in the repository.

## Details

See [`community-intel-responder/README.md`](../community-intel-responder/README.md) and [`community-intel-responder/docs/knowledge-access.md`](../community-intel-responder/docs/knowledge-access.md).
