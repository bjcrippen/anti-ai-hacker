# Community triage

Use this when classifying a new issue or discussion.

## Question

Ask `lookup_knowledge` with the user’s topic. Cite RELEASE_NOTES for versions, README for architecture, bots.md for research/update bots, and the threat-intel snapshot only for high-level source context (not exploit detail).

End with `post_public_reply`.

## Threat / intel submission

Signals: user pastes IOCs, UA strings, process/port markers, ARTEX/AOF artifacts, miss/FP reports with host evidence, or “please add detection for…”.

1. `flag_research_queue` with reason + summary.
2. Thank them; say it is labeled `research-queue` for daytime research tagging.
3. `post_public_reply` (still disclose automated AI). Do not promise a merge timeline.

## Owner contact

Signals: “talk to a human”, “contact the owner/maintainer”, “private message”, “email the author”, not merely “please help”.

1. `notify_owner` with their message and source URL.
2. `post_public_reply`: explain `owner-contact` label / Owner contact issue template; note replies are public on GitHub; disclose automated AI.
