"""Build CIR public replies and owner-notification payloads."""

from __future__ import annotations

from . import (
    DISCLOSURE_LINE,
    DISPLAY_NAME,
    LABEL_HANDLED,
    LABEL_OWNER_CONTACT,
    LABEL_OWNER_INBOX,
    LABEL_RESEARCH_QUEUE,
    MARKER_BOT_FOOTER,
    MARKER_HANDLED,
    MARKER_OWNER_CONTACT,
    MARKER_RESEARCH_QUEUE,
)
from .classify import Classification, Intent


OWNER_CONTACT_INSTRUCTIONS = (
    "Public path: keep/open a GitHub issue with the `owner-contact` label "
    "(template: **Owner contact**). The app’s Get Help flow also opens public GitHub "
    "issues — that is the documented contact channel. There is no separate private "
    "email/chat published in-repo."
)


def desired_labels(classification: Classification) -> list[str]:
    labels = [LABEL_HANDLED]
    if classification.flag_daytime_research:
        labels.append(LABEL_RESEARCH_QUEUE)
    if classification.intent == Intent.OWNER_CONTACT:
        labels.append(LABEL_OWNER_CONTACT)
    return labels


def build_template_reply(classification: Classification, *, issue_url: str = "") -> str | None:
    """Deterministic template reply (no LLM). Used as fallback and for owner-contact."""
    if classification.intent == Intent.IGNORE:
        return None

    parts: list[str] = [DISCLOSURE_LINE, ""]

    if classification.intent == Intent.THREAT_REPORT:
        parts.extend(
            [
                "Thanks for the threat / intel report.",
                "",
                f"This thread is flagged for **daytime research** (`{LABEL_RESEARCH_QUEUE}`). "
                "A research pass can tag findings into the Project store intel notes — CIR itself "
                "does **not** merge product changes or ship signatures from this reply.",
                "",
                "Helpful details if you have them: IOC type, host/process/file/UA markers, "
                "public source URL, confidence, and whether reproduction used synthetic lab traffic only.",
                "",
                MARKER_RESEARCH_QUEUE,
            ]
        )
    elif classification.intent == Intent.OWNER_CONTACT:
        parts.extend(
            [
                "You asked to reach a human / the project owner.",
                "",
                OWNER_CONTACT_INSTRUCTIONS,
                "",
                MARKER_OWNER_CONTACT,
            ]
        )
    else:
        parts.extend(
            [
                "Thanks for the question about Anti AI Hacker / AI Defender.",
                "",
                "Quick pointers:",
                "- Docs in this repo: `README.md`, `docs/DEMO.md`, `docs/bots.md`",
                "- Live Threat Monitor is heuristic host-signal monitoring (not a guaranteed threat oracle).",
                "- Miss/FP/FN feedback is user-labeled with **install-time consent** only.",
                "",
                "If this is a **threat sighting / IOC report**, use the **Threat / intel report** "
                f"issue template (label `{LABEL_RESEARCH_QUEUE}`).",
                "",
                f"If you need a **human owner**, use the **Owner contact** template (`{LABEL_OWNER_CONTACT}`) "
                "or comment `contact owner` / `@bjcrippen`.",
            ]
        )

    if issue_url:
        parts.extend(["", f"_Thread:_ {issue_url}"])

    parts.extend(["", MARKER_HANDLED, MARKER_BOT_FOOTER])
    return "\n".join(parts)


def build_reply(
    classification: Classification,
    *,
    issue_url: str = "",
    title: str = "",
    body: str = "",
    use_grok: bool = True,
) -> str | None:
    """Return markdown body for a public comment, or None to stay silent.

    When ``XAI_API_KEY`` is set and ``use_grok`` is true, question/threat replies
    may be written by xAI Grok (disclosure still enforced). Owner-contact and
    API failures use the template path.
    """
    if classification.intent == Intent.IGNORE:
        return None

    if use_grok and classification.intent != Intent.OWNER_CONTACT:
        from .grok_reply import generate_grok_reply

        generated = generate_grok_reply(
            classification,
            title=title,
            body=body,
            issue_url=issue_url,
        )
        if generated:
            # Preserve research-queue marker for threat reports.
            if (
                classification.intent == Intent.THREAT_REPORT
                and MARKER_RESEARCH_QUEUE not in generated
            ):
                generated = generated.replace(
                    MARKER_HANDLED,
                    f"{MARKER_RESEARCH_QUEUE}\n{MARKER_HANDLED}",
                    1,
                )
            return generated

    return build_template_reply(classification, issue_url=issue_url)


def owner_inbox_alert_body(
    *,
    user_message: str,
    source_url: str,
    source_author: str,
    mention_login: str = "bjcrippen",
) -> str:
    """Internal inbox comment — no AI disclosure (matches Agent SDK notify_owner)."""
    return (
        f"### Owner contact alert\n\n"
        f"- From: @{source_author or 'unknown'}\n"
        f"- Source: {source_url}\n"
        f"- Mention: @{mention_login}\n\n"
        f"**Message:**\n\n{user_message.strip() or '(empty)'}\n"
    )


def owner_notification_text(
    classification: Classification,
    *,
    issue_title: str,
    issue_url: str,
    actor: str,
) -> str:
    return (
        f"{DISPLAY_NAME} internal notify\n"
        f"intent={classification.intent.value}\n"
        f"reasons={','.join(classification.reasons)}\n"
        f"daytime_research={classification.flag_daytime_research}\n"
        f"labels={','.join(desired_labels(classification))}\n"
        f"inbox_label={LABEL_OWNER_INBOX}\n"
        f"actor={actor}\n"
        f"title={issue_title}\n"
        f"url={issue_url}\n"
        "action=assign_owner_and_labels\n"
        "no_product_merge=true\n"
    )
