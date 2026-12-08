# Community Intel Responder

Agent SDK bot for [`bjcrippen/anti-ai-hacker`](https://github.com/bjcrippen/anti-ai-hacker).

Display name: **Community Intel Responder** (standalone tracker label).

## What it does

- Watches GitHub **issues** and **discussions**
- Answers informational asks from bundled `knowledge/` (repo docs + store research snapshot)
- **Every public reply** discloses it is an **automated AI response**, not a human
- Flags threat/intel posts with label **`research-queue`** for daytime research
- Routes genuine owner-contact asks: public **`owner-contact`** label + **internal** inbox issue alert (no AI disclosure on the internal alert)
- **Does not** merge PRs or change product application code

## Events hooked

| Event | Behavior |
| --- | --- |
| `issues` opened/reopened | Model turn → knowledge + optional flag/notify → `post_public_reply` |
| `issue_comment` (questions / @bot) | Same |
| `discussion` created/reopened | Host task starts turn (Discussions are not issue-anchored) |
| `discussion_comment` created | Same |
| Pull requests | **Ignored** (`onPullRequest` → null) |

## Disclosure wording (public)

> **Automated AI response (Community Intel Responder)** — this reply was written by an automated AI assistant, not a human. For a human reply from the project owner, open an issue with the `owner-contact` label (or ask here and the bot will route it).

## Local checks

```bash
cd community-intel-responder
npx --yes "@grok/agent-sdk@0.7.8" validate --dir .
npx --yes "@grok/agent-sdk@0.7.8" info --dir . --json
npx tsc --noEmit
npx --yes "@grok/agent-sdk@0.7.8" tool call lookup_knowledge --dir . --input '{"query":"0.1.11"}'
```

Deploy with Cursor account GitHub connection (`cursorAccount`) and `serve --cursor-events --repo bjcrippen/anti-ai-hacker` (or hosted deploy with the same repo). Optional secret/env: `OWNER_NOTIFY_EMAIL`.

Model in `bot/agent.ts` is **`grok-4.7`** (Grok Build Agent SDK hosting / team billing). For the **prepaid Console** path (`api.x.ai`), use the Actions host with repo secret **`XAI_API_KEY`** — see repo [`docs/grok-api.md`](../docs/grok-api.md).

**Independent (no Cursor) host:** GitHub Actions workflow `.github/workflows/community-intel-responder.yml` + `tools/community_intel_responder/` — same labels/disclosure/no-merge contract; optional Grok replies via `XAI_API_KEY`. Prefer that path when a live Cursor Project/agent must not be required; keep only one live reply host enabled.

See `docs/knowledge-access.md` for store-notes vs repo-docs access.
