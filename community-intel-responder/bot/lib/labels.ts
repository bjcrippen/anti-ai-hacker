/** Labels Community Intel Responder uses on bjcrippen/anti-ai-hacker. */
export const LABEL_OWNER_CONTACT = "owner-contact";
export const LABEL_OWNER_INBOX = "owner-contact-inbox";
export const LABEL_RESEARCH_QUEUE = "research-queue";
export const LABEL_QUESTION = "question";

export const OWNER_INBOX_TITLE = "[Internal] Owner contact inbox";

export const DISCLOSURE_LINE =
  "> **Automated AI response (Community Intel Responder)** — this reply was written by an automated AI assistant, not a human. For a human reply from the project owner, open an issue with the `owner-contact` label (or ask here and the bot will route it).";

export const RESEARCH_QUEUE_TARGET =
  "Daytime threat-research queue: GitHub issues/discussions labeled `research-queue` are the durable handoff. Project store consumers tag findings into `/cursor/stores/bc-4c405f9b-74ca-48d6-b82a-11d58b52729a/docs/community-ai-threat-intel.md` (and optional `internal/community-intel-inbox/`). Workflow: `workflows/ai-defender-daily-research-build.md`.";
