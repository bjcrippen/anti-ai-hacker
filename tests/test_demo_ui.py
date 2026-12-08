"""Demo preload / packaging helpers (no defender logic changes)."""

from __future__ import annotations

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
