"""Demo preload / packaging helpers (no defender logic changes)."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.ui.demo_data import preload_demo_status
from anti_ai_hacker.ui.status_store import StatusStore


def test_preload_demo_status_has_events_and_ips() -> None:
    store = StatusStore()
    preload_demo_status(store)
    snap = store.snapshot()
    assert snap.blocked > 0
    assert snap.blocked_ips
    assert any(e.kind == "blocked" for e in snap.recent_events)
    assert any("DEMO MODE" in e.detail for e in snap.recent_events)
    assert any("Live Threat Monitor" in e.detail for e in snap.recent_events)


def test_status_demo_banner_packs_above_header() -> None:
    """DEMO MODE banner must sit at the top of Status body, above the header."""
    source = Path("anti_ai_hacker/ui/status_window.py").read_text(encoding="utf-8")
    assert 'style_banner(demo_banner, kind="demo")' in source
    assert (
        "demo_banner.pack(fill=tk.X, pady=(0, section), before=header)"
        in source
    )
    # Compact → detailed restore keeps demo banner above the brand header.
    assert "before=self._header" in source
    assert "self._demo_banner.pack(" in source
    # Title-bar DEMO MODE tag stays on the window title (not only the banner).
    assert 'title = "Anti AI Hacker — DEMO MODE"' in source
    # Compact view forgets demo + navy about (+ trial) with mid; action bar stays.
    assert "self._demo_banner," in source
    assert "self._about," in source
    assert "self._mid," in source
    # Pinned bottom stack is action buttons only (no Report miss Labelframe).
    assert "buttons = ttk.Frame(pinned, style=\"ActionBar.TFrame\")" in source
    assert "Report miss / FP / FN" not in source
    assert 'text="Report miss…"' not in source
    assert 'text="Mark false positive"' not in source
    compact_block = source.split("if compact:", 1)[1].split("else:", 1)[0]
    assert "self._report," not in compact_block
    # Post-removal layout polish: tighter compact chrome + shared pane pad.
    assert 'self._compact_geometry = "620x200"' in source
    assert 'self._expanded_geometry = "620x540"' in source
    assert 'pane_pad = SPACING["pane"]' in source
    assert 'pady=(sep_top, sep_bottom)' in source
    assert "list_rows = 14" in source
    # Navy info about still packs under the header (preview hierarchy).
    assert 'style_banner(about, kind="info")' in source
    # About strip is the latest daily post (live-update + clickable URL).
    assert "latest_daily_post" in source
    assert "_on_about_click" in source
    assert "_refresh_about_from_daily_posts" in source
