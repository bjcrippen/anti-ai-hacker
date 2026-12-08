# Knowledge access — Community Intel Responder

## Repo docs (canonical)

| Source | How the bot sees it |
| --- | --- |
| `README.md`, `docs/RELEASE_NOTES.md`, `docs/bots.md`, `docs/ai-attack-patterns.md`, … | Copied into `community-intel-responder/knowledge/` at sync time; also seeded into the session workspace on each wake. Cite GitHub `main` URLs in replies. |

Refresh command (from repo root after doc edits):

```bash
cp README.md docs/RELEASE_NOTES.md docs/bots.md docs/ai-attack-patterns.md \
  community-intel-responder/knowledge/
```

## Project store research notes

| Source | How the bot sees it |
| --- | --- |
| `/cursor/stores/bc-4c405f9b-74ca-48d6-b82a-11d58b52729a/docs/community-ai-threat-intel.md` (and sibling research docs) | **Not** mounted in hosted Agent SDK runtime. A curated excerpt is committed as `knowledge/community-ai-threat-intel.snapshot.md`. Daytime research continues to edit the live store file; re-snapshot when intel materially changes. |

## Research-queue handoff (threat / intel submissions)

1. Bot applies GitHub label **`research-queue`** (or opens a linked issue for Discussions).
2. Daytime research bots/humans list open `research-queue` items.
3. Findings are tagged into store `docs/community-ai-threat-intel.md` per `workflows/ai-defender-daily-research-build.md`.
4. Optional local inbox folder for exports: Project store `internal/community-intel-inbox/`.

## Owner-contact path

| Surface | Purpose |
| --- | --- |
| Label / template **`owner-contact`** | Public ask for a human owner reply |
| Issue **`[Internal] Owner contact inbox`** (`owner-contact-inbox`) | Internal bot alerts (message + link + @owner); **no** AI disclosure on this internal comment |
| In-app Get Help | Already opens **public** GitHub issues (`anti_ai_hacker/ui/support.py`) — documented contact channel |
| `OWNER_NOTIFY_EMAIL` | Optional env/secret; bot records it and still posts the inbox issue (GitHub notification is primary) |
