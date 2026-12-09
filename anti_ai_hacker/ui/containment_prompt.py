"""
Interactive containment permission flow (Tk).

Flow
----
1. Present a clear description of the installed threat candidate and what
   quarantine vs delete would do.
2. User chooses Quarantine, Delete, or Ignore (or dismisses → Ignore).
3. Quarantine → dedicated Yes/No confirm (recoverable move + manifest).
4. Delete → separate, harder Yes/No confirm (distinct wording from quarantine).
5. Only after the matching confirm does the action run.

Live NVD/KEV/advisory cross-ref runs immediately before step 1 (offline pack
``intel_tags`` fallback when live lookup fails).

Headless / no-Tk environments never act (treated as Ignore / denied).
Programmatic callers should use ``anti_ai_hacker.ui.containment`` with
explicit flags instead of this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Literal

from anti_ai_hacker.ui.containment import (
    Action,
    ContainmentCandidate,
    ContainmentError,
    ContainmentResult,
    PermissionRequired,
    delete_path,
    quarantine_path,
)
from anti_ai_hacker.ui.threat_intel_xref import enrich_containment_candidate
from anti_ai_hacker.ui.user_feedback import show_error, show_info

Choice = Literal["quarantine", "delete", "ignore"]


@dataclass(frozen=True)
class OfferDecision:
    choice: Choice
    quarantine_confirmed: bool = False
    delete_confirmed: bool = False


PromptFn = Callable[[ContainmentCandidate], OfferDecision]
ActHook = Callable[[ContainmentResult], None]
EnrichFn = Callable[[ContainmentCandidate], ContainmentCandidate]


def _intel_confirm_block(candidate: ContainmentCandidate) -> str:
    if candidate.intel_xref is None:
        return (
            "Live threat-intel cross-reference: not run yet "
            "(offline packs still apply).\n\n"
        )
    return candidate.intel_xref.format_for_ui() + "\n\n"


def describe_quarantine_confirm(candidate: ContainmentCandidate) -> str:
    return (
        "Confirm QUARANTINE?\n\n"
        f"Path: {candidate.path}\n"
        f"Threat id: {candidate.threat_id}\n\n"
        f"{_intel_confirm_block(candidate)}"
        "This will MOVE the file into "
        "%LOCALAPPDATA%\\AntiAIHacker\\quarantine (or ANTI_AI_HACKER_QUARANTINE) "
        "and write a recoverability manifest (original path, SHA-256, threat id, "
        "timestamp). The file is removed from its install location but can be "
        "restored later.\n\n"
        "This is NOT a permanent delete.\n\n"
        "Yes — quarantine now.\n"
        "No — cancel (leave the file in place)."
    )


def describe_delete_confirm(candidate: ContainmentCandidate) -> str:
    return (
        "Confirm PERMANENT DELETE?\n\n"
        f"Path: {candidate.path}\n"
        f"Threat id: {candidate.threat_id}\n\n"
        f"{_intel_confirm_block(candidate)}"
        "WARNING: This permanently removes the file from disk. "
        "Anti AI Hacker will NOT keep a quarantine copy. "
        "This confirmation is separate from and stronger than quarantine consent.\n\n"
        "Yes — permanently delete now.\n"
        "No — cancel (leave the file in place)."
    )


def prompt_containment_offer_tk(candidate: ContainmentCandidate) -> OfferDecision:
    """
    Tk multi-step permission UI.

    Returns an OfferDecision; quarantine/delete confirms are False unless the
    user accepted the matching dedicated dialog.
    """
    try:
        import tkinter as tk
        from tkinter import messagebox
    except Exception:  # noqa: BLE001
        return OfferDecision(choice="ignore")

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        # Step 1: explain + choose action. askyesnocancel:
        # Yes → quarantine path, No → delete path, Cancel → ignore.
        # We then run the dedicated confirm for the chosen action.
        choice_raw = messagebox.askyesnocancel(
            "Anti AI Hacker — Threat containment",
            candidate.describe_for_user()
            + "\n\nYes — Quarantine (recoverable)\n"
            "No — Delete (permanent; extra confirm next)\n"
            "Cancel — Ignore / leave in place",
            parent=root,
        )
        if choice_raw is None:
            return OfferDecision(choice="ignore")
        if choice_raw is True:
            ok = messagebox.askyesno(
                "Anti AI Hacker — Confirm quarantine",
                describe_quarantine_confirm(candidate),
                parent=root,
            )
            return OfferDecision(
                choice="quarantine",
                quarantine_confirmed=bool(ok),
            )
        # choice_raw is False → user selected Delete path
        ok = messagebox.askyesno(
            "Anti AI Hacker — Confirm permanent delete",
            describe_delete_confirm(candidate),
            parent=root,
        )
        return OfferDecision(
            choice="delete",
            # Delete requires the dedicated delete confirm only — we do NOT
            # treat quarantine confirm as sufficient for delete.
            delete_confirmed=bool(ok),
            # user_confirmed for delete_path means they chose the delete action.
            quarantine_confirmed=False,
        )
    finally:
        try:
            root.destroy()
        except Exception:  # noqa: BLE001
            pass


def apply_offer_decision(
    candidate: ContainmentCandidate,
    decision: OfferDecision,
) -> ContainmentResult:
    """
    Execute quarantine/delete only when the matching confirm flag is set.

    Choosing delete without ``delete_confirmed`` raises ``PermissionRequired``.
    Choosing quarantine without ``quarantine_confirmed`` raises
    ``PermissionRequired``. Ignore returns a no-op result.
    """
    if decision.choice == "ignore":
        return ContainmentResult(
            ok=True,
            action=Action.IGNORE,
            message="User ignored containment offer — no change.",
            path=candidate.path,
        )
    if decision.choice == "quarantine":
        if not decision.quarantine_confirmed:
            raise PermissionRequired(
                "Quarantine chosen but quarantine confirmation was not given."
            )
        return quarantine_path(
            candidate.path,
            threat_id=candidate.threat_id,
            user_confirmed=True,
            candidate_id=candidate.candidate_id,
            finding_category=candidate.finding_category,
            finding_detail=candidate.finding_detail,
            source=candidate.source,
        )
    if decision.choice == "delete":
        # Hard gate: delete_confirmed must be True; quarantine_confirmed alone
        # must never authorize delete.
        if not decision.delete_confirmed:
            raise PermissionRequired(
                "Delete chosen but separate delete confirmation was not given."
            )
        return delete_path(
            candidate.path,
            threat_id=candidate.threat_id,
            user_confirmed=True,
            delete_confirmed=True,
            candidate_id=candidate.candidate_id,
            finding_detail=candidate.finding_detail,
        )
    raise ContainmentError(f"unknown offer choice: {decision.choice!r}")


def run_containment_offer(
    candidate: ContainmentCandidate,
    *,
    prompt: PromptFn | None = None,
    enrich: EnrichFn | None = None,
    skip_live_xref: bool = False,
    show_result: bool = True,
) -> ContainmentResult:
    """
    Full detect→live-xref→describe→confirm→act path for one candidate.

    Live NVD/KEV/advisory cross-ref runs **before** the offer UI. Failures fall
    back to offline signature-pack ``intel_tags`` and still allow
    permission-gated containment with an explicit unavailable note.

    Existing confirm dialogs are unchanged aside from the xref block. When
    ``show_result`` is True (default), a follow-up messagebox reports success,
    cancel/no-op, or failure so the outcome is visible even if Status is closed.
    """
    from dataclasses import replace

    from anti_ai_hacker.ui.threat_intel_xref import ThreatIntelXrefResult

    prepared = candidate
    if prepared.intel_xref is None and not skip_live_xref:
        enrich_fn = enrich or (
            lambda c: enrich_containment_candidate(c, live=True, throttle_nvd=True)
        )
        try:
            prepared = enrich_fn(prepared)
        except Exception as exc:  # noqa: BLE001 — never block containment on xref
            try:
                prepared = enrich_containment_candidate(
                    prepared, live=False, throttle_nvd=False
                )
            except Exception:  # noqa: BLE001
                prepared = replace(
                    prepared,
                    intel_xref=ThreatIntelXrefResult(
                        status="unavailable",
                        note=(
                            "Live xref unavailable — offline signature packs "
                            "remain the fallback. Containment is still "
                            "permission-gated."
                        ),
                        live_attempted=True,
                        failures=(str(exc),),
                    ),
                )
            else:
                xref = prepared.intel_xref
                if xref is None or xref.status in ("skipped",):
                    prepared = replace(
                        prepared,
                        intel_xref=ThreatIntelXrefResult(
                            status="unavailable",
                            refs=() if xref is None else xref.refs,
                            note=(
                                "Live xref unavailable — offline signature packs "
                                "remain the fallback. Containment is still "
                                "permission-gated."
                            ),
                            live_attempted=True,
                            failures=(str(exc),),
                        ),
                    )

    decide = prompt or prompt_containment_offer_tk
    decision = decide(prepared)
    try:
        result = apply_offer_decision(prepared, decision)
    except PermissionRequired as exc:
        if show_result:
            show_info(
                "Anti AI Hacker — Containment",
                "Cancelled — no change to the file.\n\n"
                f"({exc})",
            )
        raise
    except ContainmentError as exc:
        if show_result:
            show_error(
                "Anti AI Hacker — Containment failed",
                str(exc),
            )
        raise
    if show_result:
        if result.action == Action.IGNORE:
            show_info(
                "Anti AI Hacker — Containment",
                result.message or "Ignored — no change to the file.",
            )
        elif result.ok:
            show_info(
                "Anti AI Hacker — Containment",
                result.message,
            )
        else:
            show_error(
                "Anti AI Hacker — Containment failed",
                result.message or "Containment did not complete.",
            )
    return result
