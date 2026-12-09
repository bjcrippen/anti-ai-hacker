"""
Project / Cloud Agent merge gate: PC online + Cursor session presence.

This module is the **agent coordination** surface for PR merges and demo
builds. It is separate from the Windows tray updater
(``check_user_pc_online_for_confirm``), which only runs on the owner PC.

Policy (Project preferences + ``workflows/local-mirror-pc-online-gate.md``):

- Cursor Project session (live voice, Desktop, coordinator chat, owner
  statement) is a **positive online** signal. Empty ``agent worker start``
  pools abstain — they are not offline.
- Cloud env ``ANTI_AI_HACKER_USER_PC_ONLINE`` is **ignored** (Windows tray /
  tests only).
- **Allow-on-undetectable:** if PC online / session presence cannot be
  detected, do **not** block — greenlight merges/builds (fall through).
- Mirror probe ``vote=abstain`` / ``evidence=unavailable`` likewise
  **allows** the Project merge gate. Positive ``diverged`` still blocks
  product-path merges until owner approve or PC re-seed.
- Mirror Initialize/Compare still need the owner Windows filesystem
  (``%LOCALAPPDATA%\\AntiAIHacker\\local_mirror\\``). A chat session alone
  cannot sync that path from cloud.
"""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict, dataclass
from typing import Any, Literal

from anti_ai_hacker.ui.local_mirror import mirror_probe_evidence

PresenceVote = Literal["online", "offline", "abstain"]
MirrorVote = Literal["pass", "fail", "abstain"]
MergeAction = Literal["allow", "block", "prefer_mirror_then_allow"]

# Env used only by Windows tray / tests — never a Cloud Agent PC signal.
CLOUD_IGNORED_PC_ONLINE_ENV = "ANTI_AI_HACKER_USER_PC_ONLINE"

POSITIVE_ONLINE_SIGNALS = (
    "explicit_user_or_coordinator_online",
    "live_project_voice_call",
    "interactive_project_desktop_session",
    "recent_desktop_sourced_agent_activity",
    "connected_self_hosted_worker",
    "fresh_pc_heartbeat_online",
)

POSITIVE_OFFLINE_SIGNALS = (
    "explicit_user_or_coordinator_offline",
    "fresh_pc_heartbeat_offline",
)

ABSENCE_ABSTAIN_SIGNALS = (
    "self_hosted_workers_empty",
    "private_worker_id_null",
    "cloud_env_ANTI_AI_HACKER_USER_PC_ONLINE_unset",
)


@dataclass(frozen=True)
class PresenceDecision:
    vote: PresenceVote
    reason: str
    signals: tuple[str, ...] = ()
    detection_available: bool = True


@dataclass(frozen=True)
class MergeGateDecision:
    """Project merge/build gate outcome (not the tray EXE apply gate)."""

    action: MergeAction
    allow_merge: bool
    presence: PresenceDecision
    mirror_vote: MirrorVote
    mirror_evidence: str
    reason: str
    mirror_sync_possible_here: bool
    owner_pc_sync_required: bool
    ignored_cloud_env: str = CLOUD_IGNORED_PC_ONLINE_ENV

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["presence"] = asdict(self.presence)
        return payload


def cloud_pc_online_env_is_signal() -> bool:
    """Always False: unset/set Cloud Agent env is not PC presence."""
    return False


def score_presence(
    *,
    explicit_online: bool = False,
    explicit_offline: bool = False,
    live_voice_or_desktop_session: bool = False,
    recent_desktop_agent_activity: bool = False,
    self_hosted_worker_connected: bool = False,
    fresh_heartbeat_online: bool | None = None,
    detection_attempted: bool = True,
) -> PresenceDecision:
    """
    Score owner PC / Cursor session presence for the Project merge gate.

    Absences (empty workers, null privateWorkerId, unset cloud env) are not
    arguments here — callers must not pass them as offline.
    """
    if explicit_offline and not explicit_online:
        return PresenceDecision(
            vote="offline",
            reason="Positive offline assertion (user/coordinator or heartbeat).",
            signals=("explicit_offline",),
            detection_available=True,
        )
    online_signals: list[str] = []
    if explicit_online:
        online_signals.append("explicit_user_or_coordinator_online")
    if live_voice_or_desktop_session:
        online_signals.append("live_project_voice_or_desktop_session")
    if recent_desktop_agent_activity:
        online_signals.append("recent_desktop_sourced_agent_activity")
    if self_hosted_worker_connected:
        online_signals.append("connected_self_hosted_worker")
    if fresh_heartbeat_online is True:
        online_signals.append("fresh_pc_heartbeat_online")
    if fresh_heartbeat_online is False and not online_signals:
        return PresenceDecision(
            vote="offline",
            reason="Fresh PC heartbeat asserts offline.",
            signals=("fresh_pc_heartbeat_offline",),
            detection_available=True,
        )
    if online_signals:
        return PresenceDecision(
            vote="online",
            reason="Positive online signal(s): " + ", ".join(online_signals),
            signals=tuple(online_signals),
            detection_available=True,
        )
    if not detection_attempted:
        return PresenceDecision(
            vote="abstain",
            reason=(
                "Presence not checked — allow-on-undetectable (do not block "
                "merges/builds)."
            ),
            signals=("detection_not_attempted",),
            detection_available=False,
        )
    return PresenceDecision(
        vote="abstain",
        reason=(
            "No positive online/offline signal — abstain. "
            "Allow-on-undetectable: do not block merges/builds."
        ),
        signals=("insufficient_signals",),
        detection_available=True,
    )


def evaluate_project_merge_gate(
    *,
    presence: PresenceDecision | None = None,
    mirror: dict[str, Any] | None = None,
    # Convenience kwargs when presence object is not pre-built:
    explicit_online: bool = False,
    explicit_offline: bool = False,
    live_voice_or_desktop_session: bool = False,
    recent_desktop_agent_activity: bool = False,
    self_hosted_worker_connected: bool = False,
    fresh_heartbeat_online: bool | None = None,
    detection_attempted: bool = True,
) -> MergeGateDecision:
    """
    Decide whether a Project agent may greenlight a green-CI merge/build.

    Undetectable presence → allow. Mirror abstain/unavailable → allow.
    Mirror fail (diverged) → block until owner approve / PC re-seed.
    Positive online with mirror pass → allow (preferred path).
    """
    if presence is None:
        presence = score_presence(
            explicit_online=explicit_online,
            explicit_offline=explicit_offline,
            live_voice_or_desktop_session=live_voice_or_desktop_session,
            recent_desktop_agent_activity=recent_desktop_agent_activity,
            self_hosted_worker_connected=self_hosted_worker_connected,
            fresh_heartbeat_online=fresh_heartbeat_online,
            detection_attempted=detection_attempted,
        )
    probe = mirror if isinstance(mirror, dict) else mirror_probe_evidence()
    mirror_vote = str(probe.get("vote") or "abstain")
    if mirror_vote not in {"pass", "fail", "abstain"}:
        mirror_vote = "abstain"
    mirror_evidence = str(probe.get("evidence") or "unavailable")
    sync_possible = bool(probe.get("reachable"))
    owner_sync_required = not (
        mirror_vote == "pass" and mirror_evidence == "positive_ok"
    )

    # Positive diverge always blocks product-path merges (not inconclusive).
    if mirror_vote == "fail":
        return MergeGateDecision(
            action="block",
            allow_merge=False,
            presence=presence,
            mirror_vote="fail",  # type: ignore[arg-type]
            mirror_evidence=mirror_evidence,
            reason=(
                "Local mirror positively diverged on the owner PC. "
                "Block product-path merge until Compare approve or re-seed. "
                f"Probe: {probe.get('reason') or mirror_evidence}"
            ),
            mirror_sync_possible_here=sync_possible,
            owner_pc_sync_required=True,
        )

    if presence.vote == "offline":
        return MergeGateDecision(
            action="allow",
            allow_merge=True,
            presence=presence,
            mirror_vote=mirror_vote,  # type: ignore[arg-type]
            mirror_evidence=mirror_evidence,
            reason=(
                "Positive offline — auto-merge allowed when CI is green. "
                f"Mirror vote={mirror_vote} (not required while offline)."
            ),
            mirror_sync_possible_here=sync_possible,
            owner_pc_sync_required=owner_sync_required,
        )

    if presence.vote == "abstain" or not presence.detection_available:
        return MergeGateDecision(
            action="allow",
            allow_merge=True,
            presence=presence,
            mirror_vote=mirror_vote,  # type: ignore[arg-type]
            mirror_evidence=mirror_evidence,
            reason=(
                "Presence undetectable/abstain — allow-on-undetectable "
                "fallthrough (do not hold merges/builds). "
                f"Mirror vote={mirror_vote}, evidence={mirror_evidence}."
            ),
            mirror_sync_possible_here=sync_possible,
            owner_pc_sync_required=owner_sync_required,
        )

    # presence.vote == online
    if mirror_vote == "pass":
        return MergeGateDecision(
            action="allow",
            allow_merge=True,
            presence=presence,
            mirror_vote="pass",
            mirror_evidence=mirror_evidence,
            reason=(
                "Owner online (Cursor session / PC signal) and mirror "
                "positive_ok — merge allowed."
            ),
            mirror_sync_possible_here=sync_possible,
            owner_pc_sync_required=False,
        )

    # Online + mirror abstain/unavailable: prefer sync when possible, but
    # do not block — chat session ≠ PC filesystem.
    return MergeGateDecision(
        action="prefer_mirror_then_allow",
        allow_merge=True,
        presence=presence,
        mirror_vote=mirror_vote,  # type: ignore[arg-type]
        mirror_evidence=mirror_evidence,
        reason=(
            "Owner online via Cursor session/PC signal, but mirror is "
            f"{mirror_evidence} (vote={mirror_vote}). Prefer owner PC "
            "Initialize+Compare when reachable; otherwise allow/fall "
            "through — do not invent sync or hold builds. "
            f"Detail: {probe.get('reason') or 'n/a'}"
        ),
        mirror_sync_possible_here=sync_possible,
        owner_pc_sync_required=True,
    )


def owner_pc_sync_checklist(
    *,
    target_sha: str = "b09f3d6c42a358f63d3bf5e1570509249af2945d",
) -> dict[str, Any]:
    """
    Best-available path for Project agents that own mirror sync coordination
    without a self-hosted worker.

    Cloud cannot execute these steps against ``%LOCALAPPDATA%``. Return the
    checklist for the owner Desktop/chat session to run on Windows.
    """
    return {
        "sync_executor": "owner_windows_pc",
        "cloud_can_execute": False,
        "self_hosted_worker_required": False,
        "reason": (
            "Cloud Agents and Project chat/voice/Desktop sessions have no "
            r"%LOCALAPPDATA%\AntiAIHacker\local_mirror\ filesystem. "
            "Initialize/Compare must run on the owner PC (or a mounted "
            "mirror root). Session presence is online for the merge gate; "
            "it is not a completed mirror sync."
        ),
        "target_sha": target_sha,
        "powershell": [
            "cd <path-to-anti-ai-hacker>",
            "git fetch origin",
            "git checkout main",
            f"git reset --hard {target_sha}",
            # Or: git pull origin main when tip already includes target
            (
                "powershell -ExecutionPolicy Bypass -File "
                "packaging\\windows\\Sync-LocalMirror.ps1 "
                f"-TargetSha {target_sha}"
            ),
            # Equivalent stepwise:
            (
                "powershell -ExecutionPolicy Bypass -File "
                "packaging\\windows\\Initialize-LocalMirror.ps1"
            ),
            (
                "powershell -ExecutionPolicy Bypass -File "
                "packaging\\windows\\Compare-LocalMirror.ps1"
            ),
        ],
        "python": [
            "PYTHONPATH=. python -m anti_ai_hacker.ui.local_mirror --snapshot",
            "PYTHONPATH=. python -m anti_ai_hacker.ui.local_mirror --compare",
            (
                "PYTHONPATH=. python -m anti_ai_hacker.bots.pc_online_gate "
                "--probe --json"
            ),
        ],
        "exit_codes_compare": {
            "0": "positive_ok",
            "2": "diverged",
            "3": "missing_or_inconclusive",
        },
    }


def probe_and_decide(
    *,
    explicit_online: bool = False,
    live_voice_or_desktop_session: bool = False,
    recent_desktop_agent_activity: bool = False,
    self_hosted_worker_connected: bool = False,
    target_sha: str = "b09f3d6c42a358f63d3bf5e1570509249af2945d",
) -> dict[str, Any]:
    """One-shot status blob for agents (JSON-friendly)."""
    # Cloud env must never be treated as a presence channel.
    _ = os.environ.get(CLOUD_IGNORED_PC_ONLINE_ENV)
    gate = evaluate_project_merge_gate(
        explicit_online=explicit_online,
        live_voice_or_desktop_session=live_voice_or_desktop_session,
        recent_desktop_agent_activity=recent_desktop_agent_activity,
        self_hosted_worker_connected=self_hosted_worker_connected,
    )
    return {
        "gate": gate.to_dict(),
        "mirror_probe": mirror_probe_evidence(),
        "cloud_env_pc_online_ignored": True,
        "cloud_env_pc_online_value_present": bool(
            (os.environ.get(CLOUD_IGNORED_PC_ONLINE_ENV) or "").strip()
        ),
        "owner_pc_sync": owner_pc_sync_checklist(target_sha=target_sha),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="anti-ai-hacker-pc-online-gate",
        description=(
            "Project merge-gate probe: session presence + mirror fallthrough. "
            "Does not sync %%LOCALAPPDATA%% from cloud."
        ),
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Probe mirror reachability and print merge-gate decision",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Mark explicit owner/coordinator online statement",
    )
    parser.add_argument(
        "--session",
        action="store_true",
        help="Mark live Project voice/Desktop/chat session presence",
    )
    parser.add_argument(
        "--desktop-agent",
        action="store_true",
        help="Mark recent Desktop-sourced agent activity",
    )
    parser.add_argument(
        "--worker-connected",
        action="store_true",
        help="Mark connected self-hosted worker (positive online only)",
    )
    parser.add_argument(
        "--target-sha",
        default="b09f3d6c42a358f63d3bf5e1570509249af2945d",
        help="Owner PC sync target SHA for checklist output",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    parser.add_argument(
        "--checklist",
        action="store_true",
        help="Print owner PC sync checklist only",
    )
    args = parser.parse_args(argv)

    if args.checklist and not args.probe:
        doc = owner_pc_sync_checklist(target_sha=args.target_sha)
        if args.json:
            print(json.dumps(doc, indent=2))
        else:
            print("Owner PC sync checklist (cloud cannot execute):")
            print(f"  target_sha: {doc['target_sha']}")
            print(f"  reason: {doc['reason']}")
            for step in doc["powershell"]:
                print(f"  PS> {step}")
        return 0

    if not args.probe and not args.checklist:
        parser.print_help()
        return 1

    payload = probe_and_decide(
        explicit_online=args.online,
        live_voice_or_desktop_session=args.session,
        recent_desktop_agent_activity=args.desktop_agent,
        self_hosted_worker_connected=args.worker_connected,
        target_sha=args.target_sha,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    gate = payload["gate"]
    print(f"allow_merge: {gate['allow_merge']}")
    print(f"action: {gate['action']}")
    print(f"presence: {gate['presence']['vote']} — {gate['presence']['reason']}")
    print(
        f"mirror: vote={gate['mirror_vote']} evidence={gate['mirror_evidence']}"
    )
    print(f"reason: {gate['reason']}")
    print(
        "owner_pc_sync_required: "
        f"{gate['owner_pc_sync_required']} "
        f"(sync_possible_here={gate['mirror_sync_possible_here']})"
    )
    if gate["owner_pc_sync_required"]:
        print("Run Sync-LocalMirror.ps1 on the owner Windows PC (see --checklist).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
