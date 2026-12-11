"""Pure helpers for Status window compact vs detailed presentation."""

from __future__ import annotations

import time
from typing import Literal

from anti_ai_hacker.ui.status_store import StatusSnapshot
from anti_ai_hacker.ui.trial import TrialStatus

StatusDetailMode = Literal["detailed", "compact"]
ListScrollPolicy = Literal["preserve", "bottom"]

# Button labels shown on the Status action row (toggle flips between them).
TOGGLE_TO_COMPACT_LABEL = "Compact view"
TOGGLE_TO_DETAILED_LABEL = "Detailed view"

DEFAULT_DETAIL_MODE: StatusDetailMode = "detailed"
# Treat yview bottom >= 1 - epsilon as "already at bottom" (sticky follow).
SCROLL_BOTTOM_EPSILON = 0.02

# Miss / FP / FN section — chevron collapse; title matches approved Status preview.
MISSES_SLIPS_SECTION_TITLE = "Report miss / FP / FN"
CHEVRON_COLLAPSED = "▶"
CHEVRON_EXPANDED = "▼"
# Prefer collapsed by default to save vertical space in small windows.
DEFAULT_MISSES_SLIPS_EXPANDED = False
# Report-misses Labelframe packs into the pinned bottom stack with Refresh /
# Get Help / Compact (not the expandable body). Compact mode keeps it visible.
REPORT_MISSES_PINNED_TO_ACTION_BAR = True


def misses_slips_chevron_label(expanded: bool) -> str:
    """Triangle chevron + section title for the miss / FP / FN header."""
    mark = CHEVRON_EXPANDED if expanded else CHEVRON_COLLAPSED
    return f"{mark} {MISSES_SLIPS_SECTION_TITLE}"


def toggle_misses_slips_expanded(expanded: bool) -> bool:
    """Flip Misses and slips body visibility."""
    return not bool(expanded)


def normalize_detail_mode(value: object) -> StatusDetailMode:
    """Coerce stored/session values to a known detail mode."""
    if value in ("compact", True, "true", "1", 1):
        return "compact"
    return "detailed"


def is_compact_mode(mode: StatusDetailMode | str | bool | None) -> bool:
    return normalize_detail_mode(mode) == "compact"


def toggle_detail_mode(mode: StatusDetailMode | str | bool | None) -> StatusDetailMode:
    """Flip compact ↔ detailed."""
    return "detailed" if is_compact_mode(mode) else "compact"


def detail_toggle_label(mode: StatusDetailMode | str | bool | None) -> str:
    """
    Label for the action-row toggle.

    When the window is detailed, the button offers Compact view.
    When compact, it offers Detailed view.
    """
    if is_compact_mode(mode):
        return TOGGLE_TO_DETAILED_LABEL
    return TOGGLE_TO_COMPACT_LABEL


def _fmt_ts(epoch: float | None) -> str:
    if not epoch:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch))


def format_status_summary(
    snap: StatusSnapshot,
    *,
    mode: StatusDetailMode | str | bool | None = DEFAULT_DETAIL_MODE,
    demo_mode: bool = False,
    trial: TrialStatus | None = None,
    containment_pending: int = 0,
    access_holds_pending: int = 0,
) -> str:
    """
    Build the summary label text for the Status window.

    Detailed mode follows the approved Status preview: airy ·-separated
    headline counters (no Mode/Trial duplication — banners own those).
    Compact mode keeps a denser single-pane summary (banners may be hidden).
    """
    compact = is_compact_mode(mode)
    live_state = "ON" if snap.live_enabled else "OFF"
    live_cats = (
        ", ".join(f"{k}={v}" for k, v in sorted(snap.live_hits_by_category.items()))
        or "none"
    )
    # Compact may hide the DEMO / trial banners — keep Mode/Trial lines there.
    mode_line = (
        "Mode: DEMO (live host signals + synthetic lab eval)\n" if demo_mode else ""
    )
    trial_line = ""
    if trial and trial.active:
        trial_line = f"Trial: {trial.days_remaining} day(s) remaining\n"
    holds = max(0, int(access_holds_pending))
    pending = max(0, int(containment_pending))

    if compact:
        event_n = len(snap.recent_events)
        ip_n = len(snap.blocked_ips)
        return (
            f"{mode_line}"
            f"{trial_line}"
            f"Live Threat Monitor: {live_state} · hits {snap.live_hit_count} "
            f"({live_cats}) · last scan {_fmt_ts(snap.last_live_scan_at)}\n"
            f"Synthetic: classified {snap.total_classified} · "
            f"blocked {snap.blocked} · slipped {snap.slipped} · "
            f"detect {snap.detection_rate:.1%} · FPR {snap.false_positive_rate:.1%}\n"
            f"Miss/FP/FN reports: {snap.miss_report_count} · "
            f"Access holds: {holds} · Containment pending: {pending} · "
            f"events {event_n} · blocked IPs {ip_n} · "
            f"last eval {_fmt_ts(snap.last_eval_at)}"
        )

    pattern_lines = []
    for name, stats in sorted(snap.by_pattern.items()):
        if not stats.get("attack_like") and name == "benign":
            continue
        pattern_lines.append(
            f"  {name}: blocked={stats.get('blocked', 0)} "
            f"slipped={stats.get('slipped', 0)}"
        )
    patterns = "\n".join(pattern_lines) or "  (no pattern data yet)"
    # Live Threat Monitor + miss handoff lead; lab eval is secondary.
    # Access holds = slip-class Allow/Deny awaiting a decision (in-app hold).
    return (
        f"Live hits: {snap.live_hit_count} · Miss reports: {snap.miss_report_count} · "
        f"Access holds: {holds} · Containment pending: {pending}\n"
        f"Live Threat Monitor: {live_state} · ({live_cats}) · "
        f"last scan {_fmt_ts(snap.last_live_scan_at)}\n"
        f"Lab eval (synthetic): classified {snap.total_classified} · "
        f"blocked {snap.blocked} · slipped {snap.slipped} · "
        f"last eval {_fmt_ts(snap.last_eval_at)}\n"
        f"Detection: {snap.detection_rate:.1%} · FPR: {snap.false_positive_rate:.1%}\n"
        f"Per-pattern (synthetic):\n{patterns}"
    )


def list_scroll_policy(
    yview_top: float,
    yview_bottom: float,
    *,
    epsilon: float = SCROLL_BOTTOM_EPSILON,
) -> ListScrollPolicy:
    """
    Decide how to restore a Listbox scroll after a full rebuild.

    Default is preserve the previous top fraction. Sticky-bottom applies only
    when the user had scrolled so the bottom of the list was in view.
    A fully-visible short list (top≈0, bottom≈1) preserves top — it is not
    treated as sticky-bottom, so growth does not jump away from the newest rows.
    """
    try:
        top = float(yview_top)
        bottom = float(yview_bottom)
    except (TypeError, ValueError):
        return "preserve"
    fully_visible = top <= epsilon and bottom >= 1.0 - epsilon
    if fully_visible:
        return "preserve"
    if bottom >= 1.0 - epsilon:
        return "bottom"
    return "preserve"


def scroll_moveto_fraction(
    policy: ListScrollPolicy,
    saved_top: float,
) -> float:
    """Fraction for ``Listbox.yview_moveto`` after a rebuild."""
    if policy == "bottom":
        return 1.0
    try:
        top = float(saved_top)
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, min(1.0, top))
