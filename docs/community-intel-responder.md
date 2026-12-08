# Community Intel Responder

**Display name:** Community Intel Responder  

Independent community Q&A for GitHub **issues** / **discussions** on
[`bjcrippen/anti-ai-hacker`](https://github.com/bjcrippen/anti-ai-hacker).

## Hosting (recommended): GitHub Actions

**Runtime that does not need a live Cursor IDE or Project / Cloud Agent:**

| Piece | Path |
| --- | --- |
| Workflow | `.github/workflows/community-intel-responder.yml` |
| Logic | `tools/community_intel_responder/` (stdlib Python) |
| Grok client | `anti_ai_hacker/intelligence/` (optional replies) |
| Self-check | `tests/test_community_intel_responder.py` |

After this workflow is on `main`, CIR replies on issue open/reopen and issue comments (non-PR). Discussion events are wired for when Discussions are enabled (currently off).

### Auto-sync from `main` (no long-running host)

CIR on GitHub Actions is **ephemeral**. Every issue / discussion / comment run starts with `actions/checkout@v4`, which clones the **latest commit on the default branch** (`main`) for that job. There is **no** always-on CIR process that needs `git pull`, a redeploy timer, or a main-push sync job.

| Host | How it stays current |
| --- | --- |
| **GitHub Actions** (recommended) | Fresh `checkout@v4` on every event — code from `main` at run start |
| **Agent SDK / Cloud Agents** (optional) | Hosted from a deployed git ref; redeploy when that host should pick up new `main` — not required when Actions is the live reply host |

Do **not** add a silent long-running puller for CIR. Merge to `main` is enough for the next Actions run.

This is separate from the **Windows tray** updater, which must never silently trust GitHub: it prompts the user and is gated by `anti_ai_hacker.ui.local_mirror.authority_allows_remote_apply` (local mirror authoritative).

### Behavior (Actions host)

| Behavior | How |
| --- | --- |
| AI disclosure | Same public disclosure line as the Agent SDK bot |
| Intelligence | **xAI API** drafts knowledge-grounded replies when the owner has configured credentials |
| Threat → daytime research | Label **`research-queue`** + `<!-- cir:research-queue -->` |
| Owner-contact path | Label **`owner-contact`** + public instructions (template; not LLM) |
| Internal owner notification | Comment on `[Internal] Owner contact inbox` (`owner-contact-inbox`), assign `bjcrippen`, Actions Job Summary; optional `CIR_OWNER_NOTIFY_WEBHOOK` |
| No product merges | No merge permissions; PR threads / merge events ignored |

### Local check

```bash
PYTHONPATH=. python3 -m pytest tests/test_community_intel_responder.py tests/test_grok_intelligence.py -q
PYTHONPATH=. python3 -m tools.community_intel_responder self-check
```

### Optional notify webhook

| Name | Purpose |
| --- | --- |
| `CIR_OWNER_NOTIFY_WEBHOOK` | Extra out-of-band ping (unset = skip) |

xAI API intelligence overview: [`docs/grok-api.md`](grok-api.md). Owner credential setup is in the Project Library (private checklist), not in release notes.

## Agent SDK project (optional richer host)

Scaffold on main: [`community-intel-responder/`](../community-intel-responder/README.md)

- Same labels / disclosure / no-merge contract
- Model already set to `grok-4.7` in `bot/agent.ts` (Grok Build Agent SDK hosting)
- Needs Cursor hosted deploy + `cursorAccount` GitHub connection to go live
- **Not required** once the Actions host is enabled; keep only one live reply host active to avoid duplicate comments

See also [`community-intel-responder/docs/knowledge-access.md`](../community-intel-responder/docs/knowledge-access.md).

## Labels / templates

| Label | Template | Purpose |
| --- | --- | --- |
| `owner-contact` | Owner contact | Public human-owner ask |
| `research-queue` | Threat / intel report | Daytime research tagging queue |
| `owner-contact-inbox` | (bot-managed issue) | Internal owner alerts only |
| `cir-handled` | (Actions) | Actions host already replied (dedupe) |

Public contact channel documented in-repo: **GitHub issues** (also used by in-app Get Help). No separate private email is published in the repository.

## Decision write-up

Project store: `/cursor/stores/bc-4c405f9b-74ca-48d6-b82a-11d58b52729a/docs/community-intel-responder-hosting.md`
