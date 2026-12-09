"""Unit tests for multi-monitor Status window placement."""

from __future__ import annotations

import pytest

from anti_ai_hacker.ui.display_placement import (
    DEFAULT_STATUS_MONITOR_INDEX,
    MonitorRect,
    geometry_on_monitor,
    list_monitors,
    parse_size,
    select_monitor,
    status_window_geometry,
)


def test_default_prefers_second_monitor_index() -> None:
    assert DEFAULT_STATUS_MONITOR_INDEX == 1


def test_parse_size() -> None:
    assert parse_size("620x560") == (620, 560)
    assert parse_size(" 420x200 ") == (420, 200)
    with pytest.raises(ValueError):
        parse_size("bogus")


def test_select_monitor_uses_second_when_present() -> None:
    primary = MonitorRect(0, 0, 1920, 1080, is_primary=True)
    secondary = MonitorRect(1920, 0, 3840, 1080, is_primary=False)
    chosen = select_monitor([primary, secondary], preferred_index=1)
    assert chosen == secondary


def test_select_monitor_falls_back_to_primary_when_only_one() -> None:
    primary = MonitorRect(0, 0, 1600, 900, is_primary=True)
    chosen = select_monitor([primary], preferred_index=1)
    assert chosen is primary


def test_select_monitor_empty_list_returns_safe_primary() -> None:
    chosen = select_monitor([], preferred_index=1)
    assert chosen.is_primary
    assert chosen.width >= 1 and chosen.height >= 1


def test_geometry_on_monitor_places_with_margin_on_second_screen() -> None:
    secondary = MonitorRect(1920, 0, 3840, 1080, is_primary=False)
    geo = geometry_on_monitor("620x560", secondary, margin=48)
    assert geo == "620x560+1968+48"


def test_geometry_on_monitor_clamps_to_small_work_area() -> None:
    tiny = MonitorRect(100, 200, 400, 500, is_primary=True)
    geo = geometry_on_monitor("620x560", tiny, margin=10)
    assert geo == "290x290+110+210"


def test_status_window_geometry_prefers_index_one() -> None:
    monitors = [
        MonitorRect(0, 0, 1920, 1080, is_primary=True),
        MonitorRect(1920, -100, 3360, 900, is_primary=False),
    ]
    geo = status_window_geometry("620x560", monitors=monitors)
    assert geo == "620x560+1968+-52"


def test_status_window_geometry_single_monitor_safe() -> None:
    monitors = [MonitorRect(0, 0, 1920, 1080, is_primary=True)]
    geo = status_window_geometry("620x560", monitors=monitors)
    assert geo == "620x560+48+48"


def test_status_window_geometry_never_raises_on_bad_monitors() -> None:
    class BadSeq:
        def __iter__(self):
            raise RuntimeError("boom")

    geo = status_window_geometry("620x560", monitors=BadSeq())  # type: ignore[arg-type]
    assert geo in {"620x560", "620x560+0+0"} or geo.startswith("620x560")


def test_list_monitors_accepts_custom_enumerator() -> None:
    secondary = MonitorRect(2000, 0, 3000, 800, is_primary=False)
    primary = MonitorRect(0, 0, 1000, 800, is_primary=True)

    def fake() -> list[MonitorRect]:
        # Unordered on purpose — list_monitors should put primary first.
        return [secondary, primary]

    ordered = list_monitors(enumerator=fake)
    assert ordered[0] is primary
    assert ordered[1] is secondary


def test_list_monitors_enumerator_failure_returns_one() -> None:
    def boom() -> list[MonitorRect]:
        raise OSError("no displays")

    rects = list_monitors(enumerator=boom)
    assert len(rects) == 1
    assert rects[0].is_primary


def test_status_window_source_uses_placement_helper() -> None:
    """Status open paths must place via status_window_geometry (not bare size)."""
    from pathlib import Path

    source = Path("anti_ai_hacker/ui/status_window.py").read_text(encoding="utf-8")
    assert "from anti_ai_hacker.ui.display_placement import status_window_geometry" in source
    assert "status_window_geometry(self._expanded_geometry)" in source
    assert 'status_window_geometry("420x200")' in source
