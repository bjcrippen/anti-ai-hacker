"""Unit tests for Status compact/detailed helpers and scroll policy."""

from __future__ import annotations

from anti_ai_hacker.ui.status_store import StatusEvent, StatusSnapshot
from anti_ai_hacker.ui.status_view import (
    CHEVRON_COLLAPSED,
    CHEVRON_EXPANDED,
    DEFAULT_MISSES_SLIPS_EXPANDED,
    MISSES_SLIPS_SECTION_TITLE,
    REPORT_MISSES_PINNED_TO_ACTION_BAR,
    TOGGLE_TO_COMPACT_LABEL,
    TOGGLE_TO_DETAILED_LABEL,
    detail_toggle_label,
    format_status_summary,
    is_compact_mode,
    list_scroll_policy,
    misses_slips_chevron_label,
    normalize_detail_mode,
    scroll_moveto_fraction,
    toggle_detail_mode,
    toggle_misses_slips_expanded,
)


def _snap(**overrides: object) -> StatusSnapshot:
    base = StatusSnapshot(
        running=True,
        last_eval_at=1_700_000_000.0,
        total_classified=10,
        blocked=7,
        slipped=3,
        false_positives=1,
        detection_rate=0.7,
        false_positive_rate=0.1,
        blocked_ips=("10.0.0.1", "10.0.0.2"),
        recent_events=(
            StatusEvent(1_700_000_001.0, "live_process", "demo hit", event_id="e1"),
            StatusEvent(1_700_000_002.0, "eval", "cycle done", event_id="e2"),
        ),
        by_pattern={
            "prompt_injection": {"blocked": 5, "slipped": 1, "attack_like": 1},
            "benign": {"blocked": 0, "slipped": 2, "attack_like": 0},
        },
        live_enabled=True,
        live_hit_count=4,
        live_hits_by_category={"process": 3, "network": 1},
        last_live_scan_at=1_700_000_010.0,
        miss_report_count=2,
    )
    if overrides:
        data = base.__dict__.copy()
        data.update(overrides)
        return StatusSnapshot(**data)
    return base


def test_normalize_and_toggle_detail_mode() -> None:
    assert normalize_detail_mode("detailed") == "detailed"
    assert normalize_detail_mode("compact") == "compact"
    assert normalize_detail_mode(True) == "compact"
    assert normalize_detail_mode("nope") == "detailed"
    assert is_compact_mode("compact") is True
    assert is_compact_mode("detailed") is False
    assert toggle_detail_mode("detailed") == "compact"
    assert toggle_detail_mode("compact") == "detailed"


def test_detail_toggle_labels() -> None:
    assert detail_toggle_label("detailed") == TOGGLE_TO_COMPACT_LABEL
    assert detail_toggle_label("compact") == TOGGLE_TO_DETAILED_LABEL
    assert TOGGLE_TO_COMPACT_LABEL == "Compact view"
    assert TOGGLE_TO_DETAILED_LABEL == "Detailed view"


def test_format_status_summary_compact_omits_patterns() -> None:
    detailed = format_status_summary(_snap(), mode="detailed")
    compact = format_status_summary(
        _snap(), mode="compact", access_holds_pending=1, containment_pending=2
    )
    assert "Per-pattern (synthetic):" in detailed
    assert "prompt_injection" in detailed
    assert "Per-pattern (synthetic):" not in compact
    assert "prompt_injection" not in compact
    assert "hits 4" in compact
    assert "events 2" in compact
    assert "blocked IPs 2" in compact
    assert "Miss/FP/FN reports: 2" in compact
    assert "Access holds: 1" in compact
    assert "Containment pending: 2" in compact


def test_format_status_summary_detailed_matches_preview_headline() -> None:
    """Detailed summary uses ·-separated preview counters (no Mode/Trial dup)."""
    text = format_status_summary(
        _snap(),
        mode="detailed",
        demo_mode=True,
        containment_pending=3,
        access_holds_pending=2,
    )
    assert text.startswith(
        "Live hits: 4 · Miss reports: 2 · Access holds: 2 · Containment pending: 3"
    )
    assert "Lab eval (synthetic): classified 10 · blocked 7 · slipped 3" in text
    assert "Mode: DEMO" not in text
    compact = format_status_summary(_snap(), mode="compact", demo_mode=True)
    assert compact.startswith("Mode: DEMO")


def test_format_status_summary_demo_and_empty() -> None:
    empty = format_status_summary(
        _snap(
            by_pattern={},
            recent_events=(),
            blocked_ips=(),
            last_eval_at=None,
            last_live_scan_at=None,
            live_hits_by_category={},
        ),
        mode="detailed",
    )
    assert "(no pattern data yet)" in empty
    assert "last scan never" in empty
    assert "last eval never" in empty


def test_list_scroll_policy_preserve_by_default() -> None:
    assert list_scroll_policy(0.0, 0.4) == "preserve"
    assert list_scroll_policy(0.2, 0.6) == "preserve"
    assert list_scroll_policy(0.5, 0.97) == "preserve"
    # Fully visible short list → preserve top (not sticky-bottom).
    assert list_scroll_policy(0.0, 1.0) == "preserve"
    # Scrolled so the bottom edge is visible → sticky-bottom.
    assert list_scroll_policy(0.8, 1.0) == "bottom"
    assert list_scroll_policy(0.9, 0.985) == "bottom"


def test_scroll_moveto_fraction() -> None:
    assert scroll_moveto_fraction("bottom", 0.25) == 1.0
    assert scroll_moveto_fraction("preserve", 0.33) == 0.33
    assert scroll_moveto_fraction("preserve", -1.0) == 0.0
    assert scroll_moveto_fraction("preserve", 2.0) == 1.0


def test_misses_slips_chevron_defaults_collapsed() -> None:
    assert DEFAULT_MISSES_SLIPS_EXPANDED is False
    assert MISSES_SLIPS_SECTION_TITLE == "Report miss / FP / FN"
    assert CHEVRON_COLLAPSED == "▶"
    assert CHEVRON_EXPANDED == "▼"
    assert misses_slips_chevron_label(False) == "▶ Report miss / FP / FN"
    assert misses_slips_chevron_label(True) == "▼ Report miss / FP / FN"
    assert toggle_misses_slips_expanded(False) is True
    assert toggle_misses_slips_expanded(True) is False
    assert REPORT_MISSES_PINNED_TO_ACTION_BAR is True
