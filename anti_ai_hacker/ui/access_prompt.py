"""
Block-first allow/deny gate for detected slips / attempted access.

When Live Threat Monitor (or another AAH detector) catches an inbound attempt
or slip-class access signal:

1. **Block by default** — the attempt is recorded as held/blocked immediately.
2. **Prompt the user** — Allow vs Deny, showing *what is trying to get in*.
3. **Allow** → ``may_proceed`` becomes True (gate releases).
4. **Deny** or **no response yet** → stay blocked (``may_proceed`` False).

This is distinct from quarantine/delete containment (``containment_prompt``):
the access gate is the first line of defense for the attempt itself.
Containment may still offer remediation for installed payloads afterward.

Headless / no-Tk environments leave the attempt blocked (treated as deny /
no response). Programmatic callers inject ``prompt`` / ``decide`` for tests.
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable, Iterable, Literal, Protocol

Decision = Literal["allow", "deny"]
AttemptState = Literal["blocked", "allowed", "denied"]


class FindingLike(Protocol):
    category: str
    detail: str
    source: str


@dataclass(frozen=True)
class AccessAttempt:
    """One inbound slip / access attempt held by the block-first gate."""

    attempt_id: str
    category: str
    source: str
    detail: str
    subject: str  # what is trying to get in (user-facing)
    target: str  # what it is trying to reach / affect (may be empty)
    detected_at: str
    state: AttemptState = "blocked"
    decided_at: str | None = None

    @property
    def is_blocked(self) -> bool:
        return self.state in ("blocked", "denied")

    @property
    def may_proceed(self) -> bool:
        return self.state == "allowed"

    def describe_for_user(self) -> str:
        """Prompt body: identifiable inbound attempt info for Allow/Deny."""
        target_line = (
            f"Target / surface: {self.target}\n" if self.target else ""
        )
        return (
            "Anti AI Hacker blocked a detected slip / attempted access.\n\n"
            f"What is trying to get in:\n  {self.subject}\n\n"
            f"Category: {self.category}\n"
            f"Source: {self.source or '(unknown)'}\n"
            f"{target_line}"
            f"Detail: {self.detail}\n"
            f"Attempt id: {self.attempt_id}\n"
            f"Detected at: {self.detected_at}\n"
            f"Current state: {self.state.upper()} "
            f"(blocked until you allow)\n\n"
            "Allow — release the block and let this attempt proceed.\n"
            "Deny — keep it blocked (default if you close or do not answer)."
        )


PromptFn = Callable[[AccessAttempt], Decision]
ActHook = Callable[[AccessAttempt], None]


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def new_attempt_id() -> str:
    return f"access-{uuid.uuid4().hex[:12]}"


def subject_from_finding(finding: FindingLike) -> str:
    """Human-readable 'what is trying to get in' from a live finding."""
    source = (finding.source or "").strip()
    detail = (finding.detail or "").strip()
    category = (finding.category or "unknown").strip().lower()
    if category == "process":
        if source:
            return f"Process / agent signal: {source}"
        return f"Process / agent signal: {detail[:160] or '(unnamed process)'}"
    if category == "network":
        if source:
            return f"Network inbound / listen signal: {source}"
        return f"Network inbound signal: {detail[:160] or '(unnamed host/port)'}"
    if category == "file":
        if source:
            return f"File / payload appearance: {source}"
        return f"File / payload appearance: {detail[:160] or '(unnamed path)'}"
    if source:
        return f"{category} signal: {source}"
    return f"{category} signal: {detail[:160] or '(unknown subject)'}"


def target_from_finding(finding: FindingLike) -> str:
    """Best-effort surface under threat (host path, port, or empty)."""
    detail = finding.detail or ""
    if finding.category == "file" and ": " in detail:
        tail = detail.rsplit(": ", 1)[-1].strip().rstrip(".,;:)")
        if tail and (tail.startswith("/") or (len(tail) > 2 and tail[1] == ":")):
            return tail
    if finding.category == "network" and finding.source:
        return f"local listen / host marker {finding.source}"
    return ""


def finding_to_access_attempt(finding: FindingLike) -> AccessAttempt:
    return AccessAttempt(
        attempt_id=new_attempt_id(),
        category=str(finding.category or "unknown"),
        source=str(finding.source or ""),
        detail=str(finding.detail or ""),
        subject=subject_from_finding(finding),
        target=target_from_finding(finding),
        detected_at=_utc_now(),
        state="blocked",
    )


def describe_access_prompt(attempt: AccessAttempt) -> str:
    return attempt.describe_for_user()


def prompt_access_decision_tk(attempt: AccessAttempt) -> Decision:
    """
    Tk Allow / Deny chooser. Closing the window or Escape → Deny (stay blocked).
    """
    try:
        import tkinter as tk
        from tkinter import ttk
    except Exception:  # noqa: BLE001
        return "deny"

    from anti_ai_hacker.ui.window_close import (
        bind_close_protocol,
        release_grabs,
        safe_destroy,
    )

    choice: dict[str, Decision] = {"value": "deny"}
    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
    except tk.TclError:
        pass

    dialog = tk.Toplevel(root)
    dialog.title("Anti AI Hacker — Blocked access attempt")
    try:
        dialog.attributes("-topmost", True)
    except tk.TclError:
        pass
    dialog.resizable(True, True)

    frame = ttk.Frame(dialog, padding=12)
    frame.pack(fill=tk.BOTH, expand=True)

    text = tk.Text(frame, width=72, height=16, wrap=tk.WORD)
    text.insert("1.0", describe_access_prompt(attempt))
    text.configure(state=tk.DISABLED)
    text.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

    buttons = ttk.Frame(frame)
    buttons.pack(fill=tk.X)

    def pick(value: Decision) -> None:
        choice["value"] = value
        release_grabs(dialog)
        safe_destroy(dialog, quit_mainloop=False)

    ttk.Button(
        buttons,
        text="Allow (release block)",
        command=lambda: pick("allow"),
    ).pack(side=tk.LEFT, padx=(0, 6))
    ttk.Button(
        buttons,
        text="Deny (keep blocked)",
        command=lambda: pick("deny"),
    ).pack(side=tk.RIGHT)

    bind_close_protocol(dialog, lambda: pick("deny"))
    dialog.bind("<Escape>", lambda _event: pick("deny"))
    dialog.update_idletasks()
    try:
        dialog.grab_set()
        dialog.focus_force()
    except tk.TclError:
        pass
    dialog.wait_window()
    release_grabs(dialog)
    safe_destroy(root, quit_mainloop=True)
    return choice["value"]


class AccessGate:
    """
    Thread-safe block-first gate.

    ``register`` / ``register_finding`` always start in ``blocked``.
    ``may_proceed`` is True only after an explicit Allow decision.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._attempts: dict[str, AccessAttempt] = {}
        self._pending_prompt: list[str] = []
        self._dedupe: set[str] = set()

    def _dedupe_key(self, finding: FindingLike) -> str:
        return (
            f"{finding.category}|{finding.source}|{finding.detail}".lower()
        )

    def register(self, attempt: AccessAttempt) -> AccessAttempt:
        """Record an already-built attempt as blocked and queue its prompt."""
        blocked = replace(
            attempt,
            state="blocked",
            decided_at=None,
        )
        with self._lock:
            self._attempts[blocked.attempt_id] = blocked
            self._pending_prompt.append(blocked.attempt_id)
        return blocked

    def register_finding(self, finding: FindingLike) -> AccessAttempt | None:
        """
        Block-first register from a live finding.

        Dedupes identical category/source/detail so one prompt covers repeats.
        Returns None when a duplicate of an already-gated attempt.
        """
        key = self._dedupe_key(finding)
        with self._lock:
            if key in self._dedupe:
                return None
            self._dedupe.add(key)
        attempt = finding_to_access_attempt(finding)
        return self.register(attempt)

    def register_findings(
        self, findings: Iterable[FindingLike]
    ) -> list[AccessAttempt]:
        out: list[AccessAttempt] = []
        for finding in findings:
            attempt = self.register_finding(finding)
            if attempt is not None:
                out.append(attempt)
        return out

    def get(self, attempt_id: str) -> AccessAttempt | None:
        with self._lock:
            return self._attempts.get(attempt_id)

    def decide(self, attempt_id: str, decision: Decision) -> AccessAttempt:
        """Apply Allow or Deny. Unknown ids raise KeyError."""
        if decision not in ("allow", "deny"):
            raise ValueError(f"invalid access decision: {decision!r}")
        with self._lock:
            current = self._attempts.get(attempt_id)
            if current is None:
                raise KeyError(attempt_id)
            state: AttemptState = "allowed" if decision == "allow" else "denied"
            updated = replace(
                current,
                state=state,
                decided_at=_utc_now(),
            )
            self._attempts[attempt_id] = updated
            return updated

    def may_proceed(self, attempt_id: str) -> bool:
        with self._lock:
            attempt = self._attempts.get(attempt_id)
            return bool(attempt and attempt.may_proceed)

    def is_held_blocked(self, attempt_id: str) -> bool:
        """True while pending (no response) or explicitly denied."""
        with self._lock:
            attempt = self._attempts.get(attempt_id)
            if attempt is None:
                return False
            return attempt.is_blocked

    def pop_pending_prompt(self) -> AccessAttempt | None:
        with self._lock:
            while self._pending_prompt:
                attempt_id = self._pending_prompt.pop(0)
                attempt = self._attempts.get(attempt_id)
                if attempt is not None and attempt.state == "blocked":
                    return attempt
            return None

    def peek_pending(self) -> list[AccessAttempt]:
        with self._lock:
            out: list[AccessAttempt] = []
            for attempt_id in self._pending_prompt:
                attempt = self._attempts.get(attempt_id)
                if attempt is not None and attempt.state == "blocked":
                    out.append(attempt)
            return out

    def pending_count(self) -> int:
        return len(self.peek_pending())

    def blocked_attempts(self) -> list[AccessAttempt]:
        with self._lock:
            return [a for a in self._attempts.values() if a.is_blocked]

    def clear(self) -> None:
        with self._lock:
            self._attempts.clear()
            self._pending_prompt.clear()
            self._dedupe.clear()


# Process-global gate used by LiveThreatMonitor + tray prompt loop.
_DEFAULT_GATE = AccessGate()


def default_access_gate() -> AccessGate:
    return _DEFAULT_GATE


def run_access_prompt(
    attempt: AccessAttempt,
    *,
    gate: AccessGate | None = None,
    prompt: PromptFn | None = None,
    show_result: bool = True,
) -> AccessAttempt:
    """
    Present Allow/Deny for a blocked attempt and apply the decision on ``gate``.

    No response path is Deny (stay blocked). Returns the post-decision attempt.
    """
    from anti_ai_hacker.ui.user_feedback import show_info

    active = gate or default_access_gate()
    # Ensure the attempt is known + blocked before prompting.
    known = active.get(attempt.attempt_id)
    if known is None:
        known = active.register(attempt)
    elif known.state != "blocked":
        return known

    decide_fn = prompt or prompt_access_decision_tk
    try:
        decision = decide_fn(known)
    except Exception:  # noqa: BLE001 — never release block on prompt failure
        decision = "deny"
    if decision not in ("allow", "deny"):
        decision = "deny"

    updated = active.decide(known.attempt_id, decision)
    if show_result:
        if updated.state == "allowed":
            show_info(
                "Anti AI Hacker — Access allowed",
                (
                    "Block released. This attempt may proceed.\n\n"
                    f"{updated.subject}\n"
                    f"Attempt id: {updated.attempt_id}"
                ),
            )
        else:
            show_info(
                "Anti AI Hacker — Access denied",
                (
                    "Attempt remains blocked.\n\n"
                    f"{updated.subject}\n"
                    f"Attempt id: {updated.attempt_id}"
                ),
            )
    return updated


def wait_until_decided(
    gate: AccessGate,
    attempt_id: str,
    *,
    timeout_sec: float = 5.0,
    poll_sec: float = 0.02,
) -> AccessAttempt | None:
    """Test helper: poll until allow/deny (or timeout → still blocked)."""
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        attempt = gate.get(attempt_id)
        if attempt is not None and attempt.state != "blocked":
            return attempt
        time.sleep(poll_sec)
    return gate.get(attempt_id)
