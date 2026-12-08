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


def test_by_pattern_includes_classified_counts() -> None:
    store = StatusStore()
    preload_demo_status(store)
    snap = store.snapshot()
    assert "prompt_injection" in snap.by_pattern
    row = snap.by_pattern["prompt_injection"]
    assert row.get("classified", 0) >= row.get("blocked", 0)
    assert "classified" in row and "blocked" in row


def test_monitor_by_pattern_maps_classified_from_metrics() -> None:
    from anti_ai_hacker.ui.monitor import EvalMonitor

    store = StatusStore()
    EvalMonitor(store).run_once()
    snap = store.snapshot()
    assert snap.by_pattern
    # At least one attack pattern should expose classified + blocked.
    attack_rows = [
        s
        for name, s in snap.by_pattern.items()
        if name != "benign" and (s.get("classified") or s.get("attack_like"))
    ]
    assert attack_rows
    assert all("classified" in s and "blocked" in s for s in attack_rows)
