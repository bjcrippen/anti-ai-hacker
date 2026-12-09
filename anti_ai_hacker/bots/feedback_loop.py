"""
App → bot feedback loop (miss / error / version-mismatch).

Ingests **research-eligible** rows from ``miss_telemetry.jsonl`` (install-time
consent approved). Denied rows stay local — this module never uploads and
never processes denied export bundles.

Actions
-------
* ``version_mismatch`` → run ``tools.check_version_sync``; optionally apply
  local pin fixes; queue a version-sync PR plan (auto-merge after viability).
* ``error`` → classify + write a code-fix proposal stub for the coding agent.
* ``miss`` / ``false_positive`` / ``false_negative`` → research handoff note
  (same major/minor tracks as the daytime research → build workflow).

Local mirror gate
-----------------
Before any **remote apply / ship** recommendation, call
``authority_allows_remote_apply`` (EXE path) and/or inspect
``authority.json`` ``last_compare`` / ``pending_remote_approval``.
If local vs proposed GitHub disagrees → ``needs_user_confirmation`` and
**do not** auto-ship. GitHub Helper Bot only relays; Community Intel
Responder only answers Q&A (no product merges).
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from anti_ai_hacker.bots.paths import feedback_actions_path, miss_telemetry_path
from anti_ai_hacker.ui.local_mirror import (
    authority_allows_remote_apply,
    load_authority,
)
from anti_ai_hacker.ui.miss_telemetry import (
    FEEDBACK_LABELS,
    mark_miss_processed,
    pending_miss_telemetry,
)

ActionKind = Literal[
    "version_sync_fix",
    "error_fix_proposal",
    "miss_research",
    "needs_user_confirmation",
    "skipped",
]

REPO_ROOT = Path(__file__).resolve().parents[2]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class FeedbackAction:
    """One classified action produced from a telemetry row."""

    ts: str
    event_id: str
    label: str
    action: ActionKind
    severity: str
    build_track: str
    message: str
    auto_ship: bool = False
    needs_user_confirmation: bool = False
    local_mirror_gate: dict[str, Any] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_feedback_row(row: dict[str, Any]) -> ActionKind:
    """Map a telemetry label to the handler action kind (pre-gate)."""
    label = str(row.get("label") or "")
    if label == "version_mismatch":
        return "version_sync_fix"
    if label == "error":
        return "error_fix_proposal"
    if label in {"miss", "false_positive", "false_negative"}:
        return "miss_research"
    return "skipped"


def evaluate_local_mirror_gate(
    *,
    remote_tag: str = "",
    remote_name: str = "",
    remote_digest: str | None = None,
    remote_size: int | None = None,
    user_approved_remote: bool = False,
) -> dict[str, Any]:
    """
    Decide whether a remote apply / ship is allowed.

    Uses EXE ``authority_allows_remote_apply`` when asset identity is provided;
    always consults ``authority.json`` pending compare flags.

    Positive evidence only: missing ``last_compare``, ``match_count == 0``,
    or inconclusive/uninitialized evidence does **not** count as a pass.
    Absences block auto-ship (need confirmation) without inventing a diverge.
    """
    doc = load_authority()
    pending = doc.get("pending_remote_approval")
    last_compare = doc.get("last_compare") if isinstance(doc.get("last_compare"), dict) else {}
    pending_paths: list[str] = []
    if isinstance(pending, dict) and pending.get("paths"):
        pending_paths = [str(p) for p in pending.get("paths") or []]

    evidence = str(last_compare.get("evidence") or "")
    match_count = int(last_compare.get("match_count") or 0)
    compare_ok_flag = bool(last_compare.get("ok")) if last_compare else False
    # Legacy last_compare without evidence: require ok + match_count > 0.
    positive_compare = bool(last_compare) and (
        evidence == "positive_ok"
        or (not evidence and compare_ok_flag and match_count > 0)
    )
    diverged_compare = bool(pending_paths) or (
        bool(last_compare)
        and (
            evidence == "diverged"
            or (
                not positive_compare
                and compare_ok_flag is False
                and int(last_compare.get("unauthorized_count") or 0) > 0
            )
        )
    )
    missing_or_inconclusive = (not last_compare) or (
        not positive_compare and not diverged_compare
    )

    asset_decision: dict[str, Any] | None = None
    asset_allowed = True
    asset_checked = False
    if remote_tag and remote_name:
        asset_checked = True
        decision = authority_allows_remote_apply(
            remote_tag=remote_tag,
            remote_name=remote_name,
            remote_digest=remote_digest,
            remote_size=remote_size,
            user_approved=user_approved_remote,
        )
        asset_allowed = bool(decision.allowed)
        asset_decision = {
            "allowed": decision.allowed,
            "matches_local": decision.matches_local,
            "requires_explicit_approval": decision.requires_explicit_approval,
            "reason": decision.reason,
            "remote_tag": decision.remote_tag,
            "local_tag": decision.local_tag,
        }

    blocked_by_compare = diverged_compare and not user_approved_remote
    # Auto-ship needs positive compare evidence unless an EXE asset positively
    # matched (matches_local) or the owner approved. Missing compare abstains
    # as "not allowed" for auto-ship — it is not a diverge invention.
    compare_allows_ship = positive_compare or user_approved_remote
    if asset_checked and asset_decision and asset_decision.get("matches_local"):
        compare_allows_ship = True
    allowed = asset_allowed and not blocked_by_compare and (
        compare_allows_ship or (asset_checked and asset_allowed and user_approved_remote)
    )
    if user_approved_remote and asset_allowed:
        # Explicit owner approval clears compare hold for this ship decision.
        allowed = True
        blocked_by_compare = False
    elif not user_approved_remote and missing_or_inconclusive and not (
        asset_checked and asset_decision and asset_decision.get("matches_local")
    ):
        allowed = False

    reason_parts: list[str] = []
    if asset_decision and not asset_decision["allowed"]:
        reason_parts.append(str(asset_decision["reason"]))
    if blocked_by_compare:
        reason_parts.append(
            "Local mirror compare disagrees with GitHub "
            f"({len(pending_paths)} pending path(s)); local wins — surface to "
            "owner before ship."
        )
    if missing_or_inconclusive and not allowed and not blocked_by_compare:
        reason_parts.append(
            "No positive local-mirror compare evidence yet (missing or "
            "inconclusive last_compare) — abstain from auto-ship until "
            "Compare-LocalMirror succeeds on the owner PC or owner approves."
        )
    if allowed and asset_decision and asset_decision.get("matches_local"):
        reason_parts.append("Local authority matches remote asset.")
    if allowed and positive_compare and not reason_parts:
        reason_parts.append("Positive local-mirror compare evidence.")
    if allowed and not reason_parts:
        reason_parts.append("Local-mirror gate cleared with positive evidence.")

    return {
        "allowed": allowed,
        "needs_user_confirmation": not allowed,
        "blocked_by_compare": blocked_by_compare,
        "compare_evidence": evidence
        or (
            "positive_ok"
            if positive_compare
            else ("diverged" if diverged_compare else "missing_or_inconclusive")
        ),
        "pending_remote_paths": pending_paths,
        "last_compare_ok": compare_ok_flag if last_compare else None,
        "asset": asset_decision,
        "reason": " ".join(reason_parts),
        "user_approved_remote": user_approved_remote,
    }


def _append_action(action: FeedbackAction, path: Path | None = None) -> None:
    target = path or feedback_actions_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(action.to_dict(), ensure_ascii=False) + "\n")


def _run_version_sync(
    repo_root: Path,
    *,
    apply_fix: bool,
) -> dict[str, Any]:
    from tools.check_version_sync import apply_sync_fixes, find_mismatches, format_report

    expected, mismatches = find_mismatches(repo_root)
    report = format_report(expected, mismatches)
    result: dict[str, Any] = {
        "expected": expected,
        "mismatch_count": len(mismatches),
        "mismatches": [
            {
                "path": m.path,
                "label": m.label,
                "expected": m.expected,
                "actual": m.actual,
            }
            for m in mismatches
        ],
        "report": report,
        "applied": False,
        "changed_files": [],
    }
    if mismatches and apply_fix:
        changed = apply_sync_fixes(repo_root, expected=expected)
        result["applied"] = True
        result["changed_files"] = changed
        # Re-check after apply.
        _, after = find_mismatches(repo_root)
        result["mismatch_count_after"] = len(after)
        result["report_after"] = format_report(expected, after)
    return result


def _write_error_proposal(
    row: dict[str, Any],
    proposals_dir: Path,
) -> Path:
    proposals_dir.mkdir(parents=True, exist_ok=True)
    event_id = str(row.get("event_id") or "unknown")
    path = proposals_dir / f"feedback-error-{event_id}.json"
    payload = {
        "kind": "error_fix_proposal",
        "event_id": event_id,
        "ts": _utc_now(),
        "severity": row.get("severity"),
        "build_track": row.get("build_track"),
        "detail": row.get("detail"),
        "source": row.get("source"),
        "notes": row.get("notes"),
        "app_version": row.get("app_version"),
        "extras": row.get("extras") or {},
        "guidance": (
            "Coding agent: reproduce from detail, open a focused fix PR, "
            "run pytest viability, auto-merge when green. Honor local-mirror "
            "gate before any remote apply."
        ),
        "auto_merge_on_green": True,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def process_feedback_row(
    row: dict[str, Any],
    *,
    repo_root: Path | None = None,
    proposals_dir: Path | None = None,
    apply_version_sync: bool = False,
    user_approved_remote: bool = False,
    remote_tag: str = "",
    remote_name: str = "",
    remote_digest: str | None = None,
    remote_size: int | None = None,
    mark_processed: bool = True,
    actions_log: Path | None = None,
) -> FeedbackAction:
    """Classify one eligible row, gate remote ship, emit an action record."""
    root = (repo_root or REPO_ROOT).resolve()
    label = str(row.get("label") or "")
    event_id = str(row.get("event_id") or "")
    severity = str(row.get("severity") or "minor")
    build_track = str(row.get("build_track") or "daily_5pm")
    kind = classify_feedback_row(row)

    gate = evaluate_local_mirror_gate(
        remote_tag=remote_tag
        or str((row.get("extras") or {}).get("remote_tag") or ""),
        remote_name=remote_name
        or str((row.get("extras") or {}).get("remote_name") or ""),
        remote_digest=remote_digest
        if remote_digest is not None
        else (row.get("extras") or {}).get("remote_digest"),
        remote_size=remote_size
        if remote_size is not None
        else (row.get("extras") or {}).get("remote_size"),
        user_approved_remote=user_approved_remote,
    )

    details: dict[str, Any] = {"label": label}

    if not row.get("research_eligible"):
        action = FeedbackAction(
            ts=_utc_now(),
            event_id=event_id,
            label=label,
            action="skipped",
            severity=severity,
            build_track=build_track,
            message="Row not research-eligible (install consent denied/undecided).",
            auto_ship=False,
            needs_user_confirmation=False,
            local_mirror_gate=gate,
            details=details,
        )
        _append_action(action, actions_log)
        return action

    # Ship gate: any action that would push/apply remote must pass.
    if gate["needs_user_confirmation"] and kind in {
        "version_sync_fix",
        "error_fix_proposal",
        "miss_research",
    }:
        # Still prepare the local plan, but mark not auto-ship.
        blocked = True
    else:
        blocked = False

    if kind == "version_sync_fix":
        sync = _run_version_sync(root, apply_fix=apply_version_sync and not blocked)
        details["version_sync"] = sync
        if blocked:
            message = (
                "Version sync planned but local mirror disagrees with GitHub — "
                "owner confirmation required before ship. "
                + str(gate.get("reason") or "")
            )
            action_kind: ActionKind = "needs_user_confirmation"
            auto_ship = False
        elif sync["mismatch_count"] == 0 and not sync.get("applied"):
            message = f"Version pins already in sync ({sync['expected']})."
            action_kind = "version_sync_fix"
            auto_ship = True
        elif sync.get("applied"):
            message = (
                f"Applied version sync to {sync['expected']}; "
                f"changed {len(sync.get('changed_files') or [])} file(s). "
                "Open/merge PR after viability (auto-merge on green)."
            )
            action_kind = "version_sync_fix"
            auto_ship = True
        else:
            message = (
                f"Version drift detected ({sync['mismatch_count']} pin(s)). "
                "Run with --apply-version-sync to rewrite pins, then open PR."
            )
            action_kind = "version_sync_fix"
            auto_ship = False
        action = FeedbackAction(
            ts=_utc_now(),
            event_id=event_id,
            label=label,
            action=action_kind,
            severity=severity,
            build_track=build_track,
            message=message.strip(),
            auto_ship=auto_ship and not blocked,
            needs_user_confirmation=blocked,
            local_mirror_gate=gate,
            details=details,
        )
    elif kind == "error_fix_proposal":
        prop_dir = proposals_dir or (root / "proposals" / "feedback")
        if not blocked:
            proposal_path = _write_error_proposal(row, prop_dir)
            details["proposal_path"] = str(proposal_path)
            message = (
                f"Wrote error fix proposal → {proposal_path.name}. "
                "Coding agent should open a viability-gated PR (auto-merge on green)."
            )
            action_kind = "error_fix_proposal"
            auto_ship = False  # proposals never silent-ship code
        else:
            message = (
                "Error fix deferred: local mirror vs GitHub mismatch — "
                "confirm with owner before remote apply. "
                + str(gate.get("reason") or "")
            )
            action_kind = "needs_user_confirmation"
            auto_ship = False
        action = FeedbackAction(
            ts=_utc_now(),
            event_id=event_id,
            label=label,
            action=action_kind,
            severity=severity,
            build_track=build_track,
            message=message.strip(),
            auto_ship=auto_ship,
            needs_user_confirmation=blocked,
            local_mirror_gate=gate,
            details=details,
        )
    elif kind == "miss_research":
        # Durable export → research-queue handoff (triage bot).
        from anti_ai_hacker.bots.miss_triage import enqueue_miss_row

        triage = enqueue_miss_row(
            row,
            notes_dir=(proposals_dir or (root / "proposals" / "miss-research")),
            write_note=not blocked,
        )
        details["handoff"] = {
            "build_track": build_track,
            "pipeline": (
                "immediate_out_of_cycle"
                if severity == "major"
                else "daily_2pm_pacific"
            ),
            "auto_merge_on_viability": True,
            "triage": triage,
        }
        if blocked:
            message = (
                "Miss/FP/FN research handoff held: local mirror gate requires "
                "owner confirmation before ship. "
                + str(gate.get("reason") or "")
            )
            action_kind = "needs_user_confirmation"
            auto_ship = False
        elif triage.get("enqueued"):
            message = (
                f"Miss telemetry triaged into research queue → {build_track} "
                f"({triage.get('pipeline')}; auto-merge after viability). "
                "No silent product merge."
            )
            action_kind = "miss_research"
            auto_ship = True
        else:
            message = (
                f"Miss telemetry triage skipped ({triage.get('reason')}). "
                f"Track={build_track}."
            )
            action_kind = "miss_research"
            auto_ship = False
        action = FeedbackAction(
            ts=_utc_now(),
            event_id=event_id,
            label=label,
            action=action_kind,
            severity=severity,
            build_track=build_track,
            message=message.strip(),
            auto_ship=auto_ship,
            needs_user_confirmation=blocked,
            local_mirror_gate=gate,
            details=details,
        )
    else:
        action = FeedbackAction(
            ts=_utc_now(),
            event_id=event_id,
            label=label,
            action="skipped",
            severity=severity,
            build_track=build_track,
            message=f"Unhandled or unknown label {label!r}.",
            auto_ship=False,
            needs_user_confirmation=False,
            local_mirror_gate=gate,
            details=details,
        )

    _append_action(action, actions_log)
    if mark_processed and event_id and action.action != "skipped":
        # Mark even needs_user_confirmation so we do not re-flood; operator
        # can re-export after approving remote.
        mark_miss_processed(event_id, path=None)
    return action


def process_pending_feedback(
    *,
    telemetry_path: Path | None = None,
    repo_root: Path | None = None,
    proposals_dir: Path | None = None,
    apply_version_sync: bool = False,
    user_approved_remote: bool = False,
    severity: str | None = None,
    labels: set[str] | None = None,
    mark_processed: bool = True,
    actions_log: Path | None = None,
) -> dict[str, Any]:
    """
    Process all research-eligible pending rows.

    Returns a summary suitable for CLI JSON output. Empty when consent denied
    (no eligible pending rows).
    """
    rows = pending_miss_telemetry(
        telemetry_path,
        severity=severity,
        research_eligible_only=True,
    )
    if labels is not None:
        rows = [r for r in rows if str(r.get("label") or "") in labels]

    actions: list[dict[str, Any]] = []
    for row in rows:
        # When processing a batch, mark against the same telemetry path.
        result = process_feedback_row(
            row,
            repo_root=repo_root,
            proposals_dir=proposals_dir,
            apply_version_sync=apply_version_sync,
            user_approved_remote=user_approved_remote,
            mark_processed=False,
            actions_log=actions_log,
        )
        if mark_processed and result.action != "skipped" and row.get("event_id"):
            mark_miss_processed(str(row["event_id"]), path=telemetry_path)
        actions.append(result.to_dict())

    confirmation = [a for a in actions if a.get("needs_user_confirmation")]
    auto_ship = [a for a in actions if a.get("auto_ship")]
    return {
        "processed_at": _utc_now(),
        "source_path": str(telemetry_path or miss_telemetry_path()),
        "count": len(actions),
        "needs_user_confirmation_count": len(confirmation),
        "auto_ship_count": len(auto_ship),
        "feedback_labels": sorted(FEEDBACK_LABELS),
        "actions": actions,
        "network_upload": False,
        "roles": {
            "github_helper_bot": "relay PRs/releases into chat only — not the fixer",
            "community_intel_responder": (
                "Q&A disclosure only — no product merges or code changes"
            ),
            "feedback_loop": "ingest + classify + version sync / fix proposals",
            "miss_telemetry_triage": (
                "export/inbox → miss_research_queue.jsonl (major/minor); "
                "no silent product merges"
            ),
        },
    }


def ingest_export_bundle(
    bundle: dict[str, Any],
    *,
    repo_root: Path | None = None,
    proposals_dir: Path | None = None,
    apply_version_sync: bool = False,
    user_approved_remote: bool = False,
    actions_log: Path | None = None,
) -> dict[str, Any]:
    """
    Ingest an ``--export-miss-telemetry`` JSON bundle (cloud or local copy).

    Respects ``research_consent`` / per-row ``research_eligible``. Does not
    rewrite the source JSONL (caller may mark processed separately).
    """
    if not bundle.get("research_consent", True):
        return {
            "processed_at": _utc_now(),
            "count": 0,
            "actions": [],
            "skipped": True,
            "reason": "export_bundle_research_consent_false",
            "network_upload": False,
        }
    events = list(bundle.get("events") or [])
    actions: list[dict[str, Any]] = []
    for row in events:
        if not row.get("research_eligible", True):
            continue
        result = process_feedback_row(
            row,
            repo_root=repo_root,
            proposals_dir=proposals_dir,
            apply_version_sync=apply_version_sync,
            user_approved_remote=user_approved_remote,
            mark_processed=False,
            actions_log=actions_log,
        )
        actions.append(result.to_dict())
    return {
        "processed_at": _utc_now(),
        "count": len(actions),
        "needs_user_confirmation_count": sum(
            1 for a in actions if a.get("needs_user_confirmation")
        ),
        "actions": actions,
        "network_upload": False,
    }
