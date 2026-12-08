"""Community Intel Responder (CIR) — GitHub Actions host (no Cursor agent required).

Aligns with labels/disclosure from `community-intel-responder/` (Agent SDK scaffold on main).
This package is the independent runtime: issues/discussions events → reply + flags.
Never merges product PRs or mutates product application code.
"""

__version__ = "0.1.0"
DISPLAY_NAME = "Community Intel Responder"

# Match community-intel-responder/bot/lib/labels.ts
LABEL_OWNER_CONTACT = "owner-contact"
LABEL_OWNER_INBOX = "owner-contact-inbox"
LABEL_RESEARCH_QUEUE = "research-queue"
LABEL_QUESTION = "question"
LABEL_HANDLED = "cir-handled"

OWNER_INBOX_TITLE = "[Internal] Owner contact inbox"

DISCLOSURE_LINE = (
    "> **Automated AI response (Community Intel Responder)** — this reply was written "
    "by an automated AI assistant, not a human. For a human reply from the project "
    "owner, open an issue with the `owner-contact` label (or ask here and the bot will "
    "route it)."
)

# Back-compat alias used in older tests/docs wording
AI_DISCLOSURE = DISCLOSURE_LINE

MARKER_RESEARCH_QUEUE = "<!-- cir:research-queue -->"
MARKER_OWNER_CONTACT = "<!-- cir:owner-contact -->"
MARKER_HANDLED = "<!-- cir:handled -->"
MARKER_BOT_FOOTER = "<!-- cir:bot -->"
