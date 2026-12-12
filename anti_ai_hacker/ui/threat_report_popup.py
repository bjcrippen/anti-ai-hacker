"""
Threat report popup opened from Status threat lists.

Actions are data-driven so new buttons can be appended later without
redesigning the dialog. Default actions: Allow, Disallow, Report error.

Allow / Disallow wire through AccessGate (same soft in-app hold as the
Live Threat Monitor slip prompts). Report error records miss telemetry
with label ``error`` (existing feedback path).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Sequence

from anti_ai_hacker.ui.access_prompt import (
    AccessAttempt,
    AccessGate,
    FindingLike,
    default_access_gate,
)
from anti_ai_hacker.ui.miss_telemetry import (
    format_build_track_for_ui,
    record_miss_telemetry,
)
from anti_ai_hacker.ui.status_store import StatusEvent
from anti_ai_hacker.ui.threat_lists import (
    ThreatListItem,
    bucket_label_for_user,
    finding_like_from_event,
    parse_access_attempt_id,
)

THREAT_REPORT_TITLE = "Threat report"
ALLOW_ACTION_LABEL = "Allow"
DISALLOW_ACTION_LABEL = "Disallow"
REPORT_ERROR_ACTION_LABEL = "Report error"


@dataclass(frozen=True)
class ThreatReportAction:
    """One popup button — append more later without layout redesign."""

    action_id: str
    label: str


DEFAULT_THREAT_REPORT_ACTIONS: tuple[ThreatReportAction, ...] = (
    ThreatReportAction("allow", ALLOW_ACTION_LABEL),
    ThreatReportAction("disallow", DISALLOW_ACTION_LABEL),
    ThreatReportAction("report_error", REPORT_ERROR_ACTION_LABEL),
)


@dataclass(frozen=True)
class _EventFinding:
    category: str
    detail: str
    source: str


@dataclass(frozen=True)
class ThreatReportResult:
    action_id: str
    item: ThreatListItem
    attempt: AccessAttempt | None = None
    message: str = ""
    telemetry_label: str = ""


def build_threat_report_body(item: ThreatListItem) -> str:
    """Plain-language popup body; technical detail is secondary."""
    label = bucket_label_for_user(item.bucket, item.confidence)
    lines = [
        item.plain_summary,
        "",
        f"Type: {label}",
        "",
        "What do you want to do?",
        "• Allow — release the hold for this item (in-app only).",
        "• Disallow — keep it held / blocked (in-app only).",
        "• Report error — tell us this look-up looks wrong.",
        "",
        "Technical detail (for support):",
        f"  {item.event.kind}: {item.event.detail}",
    ]
    if item.event.client_ip:
        lines.append(f"  Source tag: {item.event.client_ip}")
    if item.event.event_id:
        lines.append(f"  Event id: {item.event.event_id}")
    return "\n".join(lines)


def _finding_from_event(event: StatusEvent) -> FindingLike:
    raw = finding_like_from_event(event)
    return _EventFinding(
        category=raw["category"],
        detail=raw["detail"],
        source=raw["source"],
    )


def resolve_access_attempt_for_event(
    event: StatusEvent,
    *,
    gate: AccessGate | None = None,
    queue_prompt: bool = False,
) -> AccessAttempt:
    """
    Find an existing Access hold or register one for Allow/Disallow.

    Status-initiated decisions set ``queue_prompt=False`` so the tray prompt
    loop does not also pop a duplicate dialog.
    """
    active = gate or default_access_gate()
    attempt_id = parse_access_attempt_id(event.detail)
    if attempt_id:
        known = active.get(attempt_id)
        if known is not None:
            return known

    finding = _finding_from_event(event)
    matched = active.find_matching(finding)
    if matched is not None and matched.state == "blocked":
        return matched
    return active.ensure_attempt(finding, queue_prompt=queue_prompt)


def _decide_for_item(
    item: ThreatListItem,
    decision: str,
    *,
    gate: AccessGate,
) -> AccessAttempt:
    """Allow or deny, creating a fresh hold when the prior one was already decided."""
    assert decision in ("allow", "deny")
    attempt = resolve_access_attempt_for_event(
        item.event, gate=gate, queue_prompt=False
    )
    if attempt.state == "blocked":
        return gate.decide(attempt.attempt_id, decision)  # type: ignore[arg-type]

    desired = "allowed" if decision == "allow" else "denied"
    if attempt.state == desired:
        return attempt

    # Opposite or stale decision — open a new soft hold, then apply.
    finding = _finding_from_event(item.event)
    attempt = gate.ensure_attempt(
        finding, queue_prompt=False, force_new=True
    )
    return gate.decide(attempt.attempt_id, decision)  # type: ignore[arg-type]


def apply_threat_report_action(
    item: ThreatListItem,
    action_id: str,
    *,
    gate: AccessGate | None = None,
    notes: str = "",
) -> ThreatReportResult:
    """
    Apply Allow / Disallow / Report error for a threat list item.

    Unknown action ids raise ValueError (callers should only pass catalog ids).
    """
    active = gate or default_access_gate()
    aid = (action_id or "").strip().lower()

    if aid == "allow":
        attempt = _decide_for_item(item, "allow", gate=active)
        return ThreatReportResult(
            action_id="allow",
            item=item,
            attempt=attempt,
            message=(
                f"Allowed — hold released (in-app): {item.plain_summary} "
                f"(id={attempt.attempt_id})"
            ),
        )

    if aid == "disallow":
        attempt = _decide_for_item(item, "deny", gate=active)
        return ThreatReportResult(
            action_id="disallow",
            item=item,
            attempt=attempt,
            message=(
                f"Disallowed — remains held (in-app): {item.plain_summary} "
                f"(id={attempt.attempt_id})"
            ),
        )

    if aid in {"report_error", "error"}:
        event = item.event
        recorded = record_miss_telemetry(
            label="error",
            detail=event.detail or item.plain_summary,
            source=event.client_ip,
            notes=notes
            or f"User reported error from threat list: {item.plain_summary}",
            event_id=event.event_id,
            event_kind=event.kind,
            event_ts=event.timestamp,
            category=finding_like_from_event(event)["category"],
        )
        track_ui = format_build_track_for_ui(recorded.build_track)
        handoff = (
            "research-eligible"
            if recorded.research_eligible
            else "local only (consent denied/undecided)"
        )
        return ThreatReportResult(
            action_id="report_error",
            item=item,
            attempt=None,
            telemetry_label=recorded.label,
            message=(
                f"recorded error ({recorded.severity}/{track_ui}, {handoff}) "
                f"for: {item.plain_summary}"
            ),
        )

    raise ValueError(f"unknown threat report action: {action_id!r}")


def prompt_threat_report_tk(
    item: ThreatListItem,
    *,
    parent: object | None = None,
    actions: Sequence[ThreatReportAction] | None = None,
) -> str | None:
    """
    Modal threat report. Returns chosen ``action_id``, or None if dismissed.

    Closing the window / Escape dismisses without a decision (hold unchanged).
    """
    try:
        import tkinter as tk
        from tkinter import ttk
    except Exception:  # noqa: BLE001
        return None

    from anti_ai_hacker.ui.window_close import (
        bind_close_protocol,
        release_grabs,
        safe_destroy,
    )

    action_catalog = (
        tuple(actions) if actions is not None else DEFAULT_THREAT_REPORT_ACTIONS
    )
    choice: dict[str, str | None] = {"value": None}

    owns_root = parent is None
    if owns_root:
        root: object = tk.Tk()
        root.withdraw()  # type: ignore[attr-defined]
        dialog = tk.Toplevel(root)
    else:
        root = parent
        dialog = tk.Toplevel(parent)

    dialog.title(THREAT_REPORT_TITLE)
    try:
        dialog.attributes("-topmost", True)
    except tk.TclError:
        pass
    dialog.resizable(True, True)

    frame = ttk.Frame(dialog, padding=12)
    frame.pack(fill=tk.BOTH, expand=True)

    text = tk.Text(frame, width=64, height=16, wrap=tk.WORD)
    text.insert("1.0", build_threat_report_body(item))
    text.configure(state=tk.DISABLED)
    text.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

    buttons = ttk.Frame(frame)
    buttons.pack(fill=tk.X)

    def pick(action_id: str | None) -> None:
        choice["value"] = action_id
        release_grabs(dialog)
        safe_destroy(dialog, quit_mainloop=False)

    # Left-to-right catalog order — append new ThreatReportAction entries later.
    for index, action in enumerate(action_catalog):
        pad = (0, 6) if index < len(action_catalog) - 1 else (0, 0)
        ttk.Button(
            buttons,
            text=action.label,
            command=lambda aid=action.action_id: pick(aid),
        ).pack(side=tk.LEFT, padx=pad)

    bind_close_protocol(dialog, lambda: pick(None))
    dialog.bind("<Escape>", lambda _event: pick(None))
    dialog.update_idletasks()
    try:
        dialog.grab_set()
        dialog.focus_force()
    except tk.TclError:
        pass
    dialog.wait_window()
    release_grabs(dialog)
    if owns_root:
        safe_destroy(root, quit_mainloop=True)
    return choice["value"]


def run_threat_report(
    item: ThreatListItem,
    *,
    gate: AccessGate | None = None,
    parent: object | None = None,
    actions: Sequence[ThreatReportAction] | None = None,
    prompt: Callable[[ThreatListItem], str | None] | None = None,
) -> ThreatReportResult | None:
    """Show the popup (or injected prompt) and apply the chosen action."""
    choose = prompt or (
        lambda threat: prompt_threat_report_tk(
            threat, parent=parent, actions=actions
        )
    )
    action_id = choose(item)
    if not action_id:
        return None
    return apply_threat_report_action(item, action_id, gate=gate)
