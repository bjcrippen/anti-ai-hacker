"""Intent classification for Community Intel Responder (rule-based, no LLM required)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class Intent(str, Enum):
    THREAT_REPORT = "threat_report"
    OWNER_CONTACT = "owner_contact"
    QUESTION = "question"
    IGNORE = "ignore"


@dataclass(frozen=True)
class Classification:
    intent: Intent
    reasons: tuple[str, ...]
    notify_owner: bool
    flag_daytime_research: bool


_OWNER_CONTACT_RE = re.compile(
    r"\b("
    r"contact\s+(the\s+)?owner|"
    r"talk\s+to\s+(a\s+)?(human|person|owner|maintainer)|"
    r"speak\s+(to|with)\s+(a\s+)?(human|person|owner|maintainer)|"
    r"human\s+please|"
    r"escalate|"
    r"real\s+person|"
    r"@bjcrippen|"
    r"billy\s+crippen"
    r")\b",
    re.I,
)

_THREAT_RE = re.compile(
    r"\b("
    r"threat\s*report|"
    r"threat\s*/\s*intel|"
    r"intel\s*report|"
    r"ioc|"
    r"indicator\s+of\s+compromise|"
    r"sighting|"
    r"malicious\s+agent|"
    r"artex|"
    r"artx|"
    r"prompt\s*steal|"
    r"prompt\s*flux|"
    r"c2\b|"
    r"command\s+and\s+control|"
    r"webshell|"
    r"new\s+(malware|threat|attack)|"
    r"observed\s+(attack|malware|agent)|"
    r"reporting\s+(a\s+)?(threat|attack|ioc|intel)"
    r")\b",
    re.I,
)

_QUESTION_HINT_RE = re.compile(
    r"\b(how\s+(do|can|to)|what\s+(is|are|does)|why\s+|where\s+|help\s+with|question)\b",
    re.I,
)

_BOT_LOGIN_HINTS = (
    "github-actions[bot]",
    "dependabot[bot]",
    "cursor[bot]",
    "community-intel-responder",
)


def is_bot_actor(login: str | None, associations: str | None = None) -> bool:
    if associations and associations.lower() in {"bot", "app"}:
        return True
    if not login:
        return False
    lowered = login.lower()
    if lowered.endswith("[bot]"):
        return True
    return any(h in lowered for h in _BOT_LOGIN_HINTS)


def already_handled(text: str | None) -> bool:
    if not text:
        return False
    return "<!-- cir:handled -->" in text or "<!-- cir:bot -->" in text


def classify(
    *,
    title: str = "",
    body: str = "",
    labels: list[str] | None = None,
    is_pull_request: bool = False,
    actor_login: str | None = None,
    actor_association: str | None = None,
) -> Classification:
    """Classify a GitHub issue/discussion/comment for CIR handling."""
    labels = [l.lower() for l in (labels or [])]
    reasons: list[str] = []

    if is_pull_request:
        return Classification(
            intent=Intent.IGNORE,
            reasons=("pull_request_event",),
            notify_owner=False,
            flag_daytime_research=False,
        )

    if is_bot_actor(actor_login, actor_association):
        return Classification(
            intent=Intent.IGNORE,
            reasons=("bot_actor",),
            notify_owner=False,
            flag_daytime_research=False,
        )

    blob = f"{title}\n{body}".strip()
    if already_handled(body):
        return Classification(
            intent=Intent.IGNORE,
            reasons=("bot_marker_in_body",),
            notify_owner=False,
            flag_daytime_research=False,
        )

    if _OWNER_CONTACT_RE.search(blob) or "owner-contact" in labels:
        reasons.append(
            "owner_contact_phrase" if _OWNER_CONTACT_RE.search(blob) else "owner_label"
        )
        return Classification(
            intent=Intent.OWNER_CONTACT,
            reasons=tuple(reasons),
            notify_owner=True,
            flag_daytime_research=False,
        )

    if _THREAT_RE.search(blob) or "research-queue" in labels or "threat-report" in labels:
        reasons.append(
            "threat_phrase"
            if _THREAT_RE.search(blob)
            else ("research_label" if "research-queue" in labels else "threat_label")
        )
        return Classification(
            intent=Intent.THREAT_REPORT,
            reasons=tuple(reasons),
            notify_owner=True,
            flag_daytime_research=True,
        )

    # Avoid re-answering routine Q&A once CIR already handled the thread.
    if "cir-handled" in labels:
        return Classification(
            intent=Intent.IGNORE,
            reasons=("already_handled_thread",),
            notify_owner=False,
            flag_daytime_research=False,
        )

    if _QUESTION_HINT_RE.search(blob) or "question" in labels or blob:
        reasons.append("question_default")
        return Classification(
            intent=Intent.QUESTION,
            reasons=tuple(reasons),
            notify_owner=False,
            flag_daytime_research=False,
        )

    return Classification(
        intent=Intent.IGNORE,
        reasons=("empty",),
        notify_owner=False,
        flag_daytime_research=False,
    )
