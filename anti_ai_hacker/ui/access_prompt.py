"""
Block-first allow/deny gate for detected slips / attempted access.

When Live Threat Monitor catches a **slip-class** host signal (malicious_agent,
high file IOC, UA/canary/intent combo — not shadow-AI inventory):

1. **Hold for review** — recorded as blocked in-app immediately (soft gate;
   no OS kill / firewall; network blocking is out of scope).
2. **Prompt the user** — Allow vs Deny, showing *what is trying to get in*.
3. **Allow** → ``may_proceed`` becomes True (gate releases the hold).
4. **Deny** or **no response yet** → stay held (``may_proceed`` False).

Inventory-only hits (local AI tools, bare AI ports, sensitive-dir watch)
surface in Status only — they do **not** open Allow/Deny.

This is distinct from quarantine/delete containment (``containment_prompt``):
the access gate records the user's decision on the attempt; containment may
still offer remediation for installed payloads afterward.

Headless / no-Tk environments leave the attempt held (treated as deny /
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

    def user_facing_state(self) -> str:
        """Honest Status/prompt label — soft in-app hold, not OS block."""
        if self.state == "allowed":
            return "ALLOWED (hold released)"
        if self.state == "denied":
            return "HELD (denied)"
        return "HELD (awaiting Allow/Deny)"

    def describe_for_user(self) -> str:
        """Prompt body: identifiable inbound attempt info for Allow/Deny."""
        target_line = (
            f"Target / surface: {self.target}\n" if self.target else ""
        )
        return (
            "Anti AI Hacker held a detected slip / attempted access for review.\n\n"
            f"What is trying to get in:\n  {self.subject}\n\n"
            f"Category: {self.category}\n"
            f"Source: {self.source or '(unknown)'}\n"
            f"{target_line}"
            f"Detail: {self.detail}\n"
            f"Attempt id: {self.attempt_id}\n"
            f"Detected at: {self.detected_at}\n"
            f"Current state: {self.user_facing_state()}\n\n"
            "This is an in-app hold (Allow/Deny records your decision). "
            "OS process kill and network firewall blocking are out of scope; "
            "installed payloads may still get a separate quarantine/delete offer.\n\n"
            "Allow — release the hold for this attempt.\n"
            "Deny — keep it held (default if you close or do not answer)."
        )


# User-facing chrome (must not imply OS kill / firewall).
ACCESS_PROMPT_TITLE = "Anti AI Hacker — Slip held for review"
ALLOW_BUTTON_LABEL = "Allow (release hold)"
DENY_BUTTON_LABEL = "Deny (keep held)"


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


def finding_is_access_gate_eligible(finding: FindingLike) -> bool:
    """
    True only for slip-class / malicious host signals that should open Allow/Deny.

    Status-surface inventory (shadow AI tools, bare AI listen ports, sensitive-dir
    watch noise) stays on the event list without a prompt — reactionary defense
    against threats that show up, not every local AI process.
    """
    detail = (finding.detail or "").lower()
    source = (finding.source or "").lower()
    if "shadow_ai_inventory" in detail and "malicious_agent" not in detail:
        return False
    if "new path under sensitive watch" in detail:
        return False
    if (
        "mtime change under sensitive watch" in detail
        and "ai-malware" not in detail
    ):
        return False
    # Slip-class / high-IOC signals.
    if "malicious_agent" in detail:
        return True
    if any(
        needle in detail
        for needle in (
            "ai-malware file ioc",
            "file ioc under programdata",
            "medium file ioc",
        )
    ):
        return True
    if any(
        needle in detail
        for needle in (
            "user-agent",
            "canary",
            "intent-id",
            "intent id",
        )
    ):
        return True
    if source.startswith("intent:") or "intent:" in source:
        return True
    return False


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
    dialog.title(ACCESS_PROMPT_TITLE)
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
        text=ALLOW_BUTTON_LABEL,
        command=lambda: pick("allow"),
    ).pack(side=tk.LEFT, padx=(0, 6))
    ttk.Button(
        buttons,
        text=DENY_BUTTON_LABEL,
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

    def register_finding(
        self,
        finding: FindingLike,
        *,
        require_eligible: bool = True,
    ) -> AccessAttempt | None:
        """
        Block-first register from a live finding.

        By default only slip-class findings are gated (see
        ``finding_is_access_gate_eligible``). Dedupes identical
        category/source/detail so one prompt covers repeats.
        Returns None when ineligible or a duplicate of an already-gated attempt.
        """
        if require_eligible and not finding_is_access_gate_eligible(finding):
            return None
        key = self._dedupe_key(finding)
        with self._lock:
            if key in self._dedupe:
                return None
            self._dedupe.add(key)
        attempt = finding_to_access_attempt(finding)
        return self.register(attempt)

    def register_findings(
        self,
        findings: Iterable[FindingLike],
        *,
        require_eligible: bool = True,
    ) -> list[AccessAttempt]:
        out: list[AccessAttempt] = []
        for finding in findings:
            attempt = self.register_finding(
                finding, require_eligible=require_eligible
            )
            if attempt is not None:
                out.append(attempt)
        return out

    def get(self, attempt_id: str) -> AccessAttempt | None:
        with self._lock:
            return self._attempts.get(attempt_id)

    def find_matching(self, finding: FindingLike) -> AccessAttempt | None:
        """Return the newest attempt with the same category/source/detail key."""
        key = self._dedupe_key(finding)
        with self._lock:
            matches = [
                attempt
                for attempt in self._attempts.values()
                if self._dedupe_key(attempt) == key
            ]
        if not matches:
            return None
        # Prefer still-blocked, then newest detected_at string.
        blocked = [a for a in matches if a.state == "blocked"]
        pool = blocked or matches
        return sorted(pool, key=lambda a: a.detected_at, reverse=True)[0]

    def ensure_attempt(
        self,
        finding: FindingLike,
        *,
        queue_prompt: bool = True,
        force_new: bool = False,
    ) -> AccessAttempt:
        """
        Return an AccessAttempt for ``finding``.

        When ``queue_prompt`` is False (Status threat-report path), the tray
        Allow/Deny loop will not also pop a duplicate dialog. ``force_new``
        skips dedupe so a fresh hold can be created after a prior decision.
        """
        if not force_new:
            existing = self.find_matching(finding)
            if existing is not None and existing.state == "blocked":
                return existing
            if existing is not None and not queue_prompt:
                # Reuse decided attempt when caller only needs identity.
                return existing
        key = self._dedupe_key(finding)
        with self._lock:
            if force_new:
                self._dedupe.discard(key)
            elif key in self._dedupe:
                # Another registration already owns this key — reuse it.
                pass
            else:
                self._dedupe.add(key)
        if not force_new:
            existing = self.find_matching(finding)
            if existing is not None:
                return existing
        attempt = finding_to_access_attempt(finding)
        blocked = replace(attempt, state="blocked", decided_at=None)
        with self._lock:
            self._dedupe.add(key)
            self._attempts[blocked.attempt_id] = blocked
            if queue_prompt:
                self._pending_prompt.append(blocked.attempt_id)
        return blocked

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
            # Drop from pending prompt queue so tray loop skips it.
            self._pending_prompt = [
                pending_id
                for pending_id in self._pending_prompt
                if pending_id != attempt_id
            ]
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
                    "Hold released for this attempt (in-app decision only).\n\n"
                    f"{updated.subject}\n"
                    f"Attempt id: {updated.attempt_id}"
                ),
            )
        else:
            show_info(
                "Anti AI Hacker — Access denied",
                (
                    "Attempt remains held for review (in-app decision only).\n\n"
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
