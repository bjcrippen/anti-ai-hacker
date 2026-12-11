"""
Install-time / first-run consent for miss telemetry research handoff.

One-time approve or deny. No per-miss prompts.

- Approved: miss/FP/FN rows are research-eligible (major fast-track + minor daily).
- Denied (or undecided): local JSONL only — never export/send for research.

**Deny is non-blocking:** install continues; tray/monitor/eval keep working.
Consent only gates research handoff / build pipeline from miss telemetry.

Persisted at ``%LOCALAPPDATA%\\AntiAIHacker\\miss_consent.json``
(Linux/macOS: ``~/.anti_ai_hacker/miss_consent.json``).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from anti_ai_hacker.bots.paths import app_data_dir

ConsentDecision = Literal["approved", "denied"]

CONSENT_FILENAME = "miss_consent.json"
SCHEMA_VERSION = 1

CONSENT_PROMPT_TEXT = (
    "Anti AI Hacker is reactionary AI-threat defense. Live Threat Monitor "
    "watches host signals (AI/agent processes, sensitive dirs, local AI ports) "
    "and shows Status; quarantine/delete runs only after you confirm "
    "(never silent remediation).\n\n"
    "Miss / false-positive / false-negative reports you file may be collected "
    "and sent to the Anti AI Hacker research bot for analysis and detection "
    "corrections. Approved fixes may be built and deployed "
    "(major misses can trigger an out-of-cycle build; minor misses follow the "
    "daily 2 PM Pacific build). Auto-merge applies after viability checks pass "
    "when local mirror authority allows.\n\n"
    "Approve once to allow research handoff automatically for all future reports.\n"
    "Deny to keep reports on this machine only (local log; never send).\n\n"
    "Denying does NOT block install or using Anti AI Hacker — it only disables "
    "sending miss telemetry for research/builds. This is install-time consent "
    "only (no per-miss prompts)."
)


@dataclass(frozen=True)
class MissConsentStatus:
    decided: bool
    approved: bool
    decision: str | None
    decided_at: str | None
    path: Path

    @property
    def research_eligible(self) -> bool:
        return self.decided and self.approved


def miss_consent_path() -> Path:
    path = app_data_dir() / CONSENT_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def load_miss_consent() -> MissConsentStatus:
    path = miss_consent_path()
    if not path.is_file():
        return MissConsentStatus(
            decided=False,
            approved=False,
            decision=None,
            decided_at=None,
            path=path,
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return MissConsentStatus(
            decided=False,
            approved=False,
            decision=None,
            decided_at=None,
            path=path,
        )
    decision = raw.get("decision")
    if decision not in {"approved", "denied"}:
        return MissConsentStatus(
            decided=False,
            approved=False,
            decision=None,
            decided_at=None,
            path=path,
        )
    return MissConsentStatus(
        decided=True,
        approved=(decision == "approved"),
        decision=decision,
        decided_at=str(raw.get("decided_at") or "") or None,
        path=path,
    )


def save_miss_consent(decision: ConsentDecision) -> MissConsentStatus:
    if decision not in {"approved", "denied"}:
        raise ValueError(f"invalid consent decision: {decision!r}")
    path = miss_consent_path()
    decided_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )
    payload = {
        "schema_version": SCHEMA_VERSION,
        "decision": decision,
        "decided_at": decided_at,
        "prompt_version": 2,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return load_miss_consent()


def is_miss_research_consented() -> bool:
    """True only when install/first-run consent was explicitly approved."""
    return load_miss_consent().research_eligible


def ensure_miss_consent_interactive() -> MissConsentStatus:
    """
    If undecided, show a one-time Tk approve/deny dialog (first-run fallback).
    Installer should call ``save_miss_consent`` directly when possible.
    """
    current = load_miss_consent()
    if current.decided:
        return current
    try:
        import tkinter as tk
        from tkinter import messagebox
    except Exception:  # noqa: BLE001
        # Headless / no Tk: leave undecided → treat as denied for research.
        return current

    root = tk.Tk()
    root.withdraw()
    try:
        # askyesno: Yes = approve, No = deny. Closing is treated as deny.
        approved = messagebox.askyesno(
            "Miss telemetry — install-time consent",
            CONSENT_PROMPT_TEXT + "\n\nApprove research handoff?",
            parent=root,
        )
        if approved:
            status = save_miss_consent("approved")
            messagebox.showinfo(
                "Consent saved",
                (
                    "Research handoff approved (install-time, no per-miss prompts).\n"
                    "Future miss/FP/FN reports are research-eligible.\n"
                    f"Saved: {status.path}"
                ),
                parent=root,
            )
            return status
        status = save_miss_consent("denied")
        messagebox.showinfo(
            "Consent saved",
            (
                "Research handoff denied (install-time).\n"
                "Reports stay on this machine only (local log).\n"
                "Live Threat Monitor / Status / product use are unchanged.\n"
                f"Saved: {status.path}"
            ),
            parent=root,
        )
        return status
    finally:
        from anti_ai_hacker.ui.window_close import safe_destroy

        safe_destroy(root, quit_mainloop=True)
