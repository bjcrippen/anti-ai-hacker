"""
Glanceable AI vs non-AI threat lists for Status / Live Threat Monitor.

Classifies existing Status events into two buckets using product signals
already present in kind/detail (malicious_agent, shadow_ai_inventory,
AI-malware IOCs, sensitive-watch noise, synthetic patterns). Does **not**
invent AI attribution — weak/unknown rows stay honest and land in the
non-AI list with clear "not sure" wording.

User-facing list lines are plain everyday language; technical detail stays
out of the glanceable row (popup / secondary surfaces keep the raw text).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Iterable, Literal, Sequence

from anti_ai_hacker.ui.status_store import StatusEvent

ThreatBucket = Literal["ai", "non_ai"]
ThreatConfidence = Literal["known", "unknown"]

AI_THREATS_SECTION_TITLE = "Possible AI threats"
NON_AI_THREATS_SECTION_TITLE = "Possible non-AI threats"

# Status dual-list affordance after Report-misses bottom box removal (#96/#99).
# Must name the Threat report actions: Allow / Disallow / Report error.
THREAT_LIST_ACTION_HINT = (
    "Select a row, then click or press Enter for "
    "Allow / Disallow / Report error."
)

# Kinds that belong on the threat lists (not eval/info/miss bookkeeping).
_THREAT_KIND_PREFIXES: tuple[str, ...] = ("live_",)
_THREAT_KINDS: frozenset[str] = frozenset(
    {
        "access_hold",
        "containment_offer",
        "blocked",
    }
)

_AI_DETAIL_MARKERS: tuple[str, ...] = (
    "malicious_agent",
    "shadow_ai_inventory",
    "ai-malware",
    "ai-tooling",
    "ai/agent",
    "llm api",
    "llm ",
    "script-host",
    "settings-tamper",
    "settings_tamper",
    "user-agent",
    "canary",
    "intent-id",
    "intent:",
    "mcp/agent",
    "artex",
    "aof",
    "prompt_injection",
    "ai_phishing",
    "model_poisoning",
    "llm_fuzz",
)

_AI_SYNTHETIC_PATTERNS: tuple[str, ...] = (
    "prompt_injection",
    "ai_phishing",
    "model_poisoning",
    "llm_fuzz_campaign",
    "llm_fuzz",
)

_NON_AI_DETAIL_MARKERS: tuple[str, ...] = (
    "sensitive watch",
    "classic_injection",
    "malformed_payload",
)

_NON_AI_SYNTHETIC_PATTERNS: tuple[str, ...] = (
    "classic_injection_marker",
    "classic_injection",
    "malformed_payload",
    "vuln_scan_bot",
)

_ATTEMPT_ID_RE = re.compile(r"\(id=(access-[a-f0-9]+)\)", re.I)


@dataclass(frozen=True)
class ThreatClass:
    bucket: ThreatBucket
    confidence: ThreatConfidence


@dataclass(frozen=True)
class ThreatListItem:
    """One glanceable row + the underlying Status event."""

    event: StatusEvent
    bucket: ThreatBucket
    confidence: ThreatConfidence
    plain_summary: str
    list_line: str

    @property
    def event_id(self) -> str:
        return self.event.event_id or ""


def is_threat_list_event(event: StatusEvent) -> bool:
    """True when the event should appear on the AI / non-AI threat lists."""
    kind = (event.kind or "").strip().lower()
    if not kind:
        return False
    if kind in _THREAT_KINDS:
        return True
    return any(kind.startswith(prefix) for prefix in _THREAT_KIND_PREFIXES)


def classify_threat(
    kind: str,
    detail: str,
    source: str = "",
) -> ThreatClass:
    """
    Bucket a signal using existing product language in kind/detail/source.

    Unknown / weak classification → non_ai + confidence unknown (honest;
    avoids false AI attribution while keeping the two-list structure).
    """
    kind_l = (kind or "").strip().lower()
    detail_l = (detail or "").strip().lower()
    source_l = (source or "").strip().lower()
    blob = f"{kind_l} {detail_l} {source_l}"

    if any(marker in blob for marker in _AI_DETAIL_MARKERS):
        return ThreatClass("ai", "known")
    if any(pattern in blob for pattern in _AI_SYNTHETIC_PATTERNS):
        return ThreatClass("ai", "known")
    # Live process/network/file without explicit AI markers still often come
    # from AI-tooling packs — only treat as AI when the detail already said so.
    if any(marker in blob for marker in _NON_AI_DETAIL_MARKERS):
        return ThreatClass("non_ai", "known")
    if any(pattern in blob for pattern in _NON_AI_SYNTHETIC_PATTERNS):
        return ThreatClass("non_ai", "known")

    return ThreatClass("non_ai", "unknown")


def classify_status_event(event: StatusEvent) -> ThreatClass:
    return classify_threat(event.kind, event.detail, event.client_ip)


def plain_threat_summary(
    kind: str,
    detail: str,
    source: str = "",
    *,
    threat_class: ThreatClass | None = None,
) -> str:
    """Everyday-language one-liner; no ports, paths, or security jargon."""
    tc = threat_class or classify_threat(kind, detail, source)
    kind_l = (kind or "").strip().lower()
    detail_l = (detail or "").strip().lower()

    if tc.confidence == "unknown":
        return "Unusual activity — we're not sure if AI is involved."

    if kind_l == "access_hold":
        return "We're holding this for your decision before anything else happens."

    if kind_l == "containment_offer":
        if "malicious_agent" in detail_l or "ai-malware" in detail_l:
            return (
                "A saved file may be AI malware — waiting for your OK to "
                "quarantine or delete it."
            )
        return (
            "A saved file may be harmful — waiting for your OK to quarantine "
            "or delete it."
        )

    if kind_l == "blocked":
        if any(p in detail_l for p in _AI_SYNTHETIC_PATTERNS):
            return "Lab test: an AI-style attack was blocked."
        if any(p in detail_l for p in _NON_AI_SYNTHETIC_PATTERNS):
            return "Lab test: a regular (non-AI) attack was blocked."
        return "Lab test: an attack sample was blocked."

    if "malicious_agent" in detail_l:
        if "settings-tamper" in detail_l or "settings_tamper" in detail_l:
            return (
                "Something may be changing your AI assistant settings "
                "without permission."
            )
        if "user-agent" in detail_l or "canary" in detail_l or "intent" in detail_l:
            return "A program is using a known AI-attack fingerprint."
        if "port" in detail_l or "console" in detail_l:
            return "A suspicious AI attack console may be open on this computer."
        if "host" in detail_l:
            return "A program may be contacting a known AI-attack service."
        return "Something that looks like an AI hacking tool may be running."

    if "shadow_ai_inventory" in detail_l:
        if "settings-tamper" in detail_l or "settings_tamper" in detail_l:
            return (
                "A program that isn't your usual AI app touched AI helper "
                "settings."
            )
        if "mcp" in detail_l or "config" in detail_l:
            return "An AI helper config file appeared or changed."
        if "host" in detail_l:
            return "A program may be talking to an everyday AI online service."
        return "An AI helper program is running on this computer."

    if "ai-malware" in detail_l:
        if "mtime" in detail_l or "change" in detail_l:
            return "A file that often belongs to AI malware was changed."
        return "A file that often belongs to AI malware showed up."

    if "medium file ioc" in detail_l:
        return "A file that sometimes shows up with AI malware appeared."

    if "ai-tooling port" in detail_l or "listening on ai" in detail_l:
        return "An AI service on this computer looks open for connections."

    if "noisy port" in detail_l and ("ai" in detail_l or "agent" in detail_l):
        return (
            "A common network door is open while an AI helper is also running."
        )

    if "script-host" in detail_l and "llm" in detail_l:
        return "A script may be calling an online AI service in a risky way."

    if "llm api" in detail_l or (
        "host" in detail_l and ("openai" in detail_l or "anthropic" in detail_l)
    ):
        return "A program may be talking to an online AI service."

    if "sensitive watch" in detail_l:
        if "mtime" in detail_l or "change" in detail_l:
            return "A private folder file was changed."
        return "A new file appeared in a private folder."

    if kind_l.startswith("live_process"):
        return "A watched program matched a security rule."
    if kind_l.startswith("live_file"):
        return "A watched file matched a security rule."
    if kind_l.startswith("live_network"):
        return "Network activity matched a security rule."

    if tc.bucket == "ai":
        return "Possible AI-related activity was noticed."
    return "Possible non-AI activity was noticed."


def format_threat_list_line(
    event: StatusEvent,
    *,
    threat_class: ThreatClass | None = None,
    plain_summary: str | None = None,
) -> str:
    """Glanceable list row: time + plain summary only."""
    tc = threat_class or classify_status_event(event)
    summary = plain_summary or plain_threat_summary(
        event.kind, event.detail, event.client_ip, threat_class=tc
    )
    stamp = time.strftime("%H:%M:%S", time.localtime(event.timestamp))
    if tc.confidence == "unknown":
        return f"{stamp}  {summary}"
    return f"{stamp}  {summary}"


def build_threat_list_item(event: StatusEvent) -> ThreatListItem | None:
    if not is_threat_list_event(event):
        return None
    tc = classify_status_event(event)
    summary = plain_threat_summary(
        event.kind, event.detail, event.client_ip, threat_class=tc
    )
    return ThreatListItem(
        event=event,
        bucket=tc.bucket,
        confidence=tc.confidence,
        plain_summary=summary,
        list_line=format_threat_list_line(
            event, threat_class=tc, plain_summary=summary
        ),
    )


def partition_threat_events(
    events: Iterable[StatusEvent],
    *,
    limit: int | None = 40,
) -> tuple[list[ThreatListItem], list[ThreatListItem]]:
    """
    Split events into (possible AI threats, possible non-AI threats).

    Unknown-confidence rows go in the non-AI list with honest wording.
    Order follows the input (newest-first StatusStore deque).
    """
    ai: list[ThreatListItem] = []
    non_ai: list[ThreatListItem] = []
    for event in events:
        item = build_threat_list_item(event)
        if item is None:
            continue
        if item.bucket == "ai":
            ai.append(item)
        else:
            non_ai.append(item)
        if limit is not None and (len(ai) + len(non_ai)) >= limit:
            break
    return ai, non_ai


def parse_access_attempt_id(detail: str) -> str | None:
    """Extract ``access-…`` id from an access_hold Status line, if present."""
    match = _ATTEMPT_ID_RE.search(detail or "")
    if not match:
        return None
    return match.group(1)


def finding_like_from_event(event: StatusEvent) -> dict[str, str]:
    """Minimal finding dict for AccessGate registration from a Status row."""
    kind = (event.kind or "").strip().lower()
    category = "unknown"
    if kind.startswith("live_"):
        category = kind[len("live_") :] or "unknown"
    elif kind == "access_hold":
        category = "access"
    elif kind == "containment_offer":
        category = "file"
    elif kind == "blocked":
        category = "synthetic"
    return {
        "category": category,
        "detail": event.detail or "",
        "source": event.client_ip or "",
    }


def empty_list_placeholder(bucket: ThreatBucket) -> str:
    if bucket == "ai":
        return "(no possible AI threats yet)"
    return "(no possible non-AI threats yet)"


def section_title(bucket: ThreatBucket) -> str:
    if bucket == "ai":
        return AI_THREATS_SECTION_TITLE
    return NON_AI_THREATS_SECTION_TITLE


def bucket_label_for_user(bucket: ThreatBucket, confidence: ThreatConfidence) -> str:
    if confidence == "unknown":
        return "Not clearly AI-related (we're not sure)"
    if bucket == "ai":
        return "Possible AI threat"
    return "Possible non-AI threat"
