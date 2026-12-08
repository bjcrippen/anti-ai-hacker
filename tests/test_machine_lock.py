"""Startup bind/mismatch helper tests."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.ui import machine_lock


def test_first_bind_then_ok(tmp_path: Path, monkeypatch) -> None:
    lock = tmp_path / "machine_lock.json"
    monkeypatch.setattr(machine_lock, "lock_path", lambda: lock)
    monkeypatch.setattr(machine_lock, "current_fingerprint", lambda: "abc123")
    first = machine_lock.check_or_bind()
    assert first.ok and first.bound
    second = machine_lock.check_or_bind()
    assert second.ok and not second.bound


def test_mismatch_refuses(tmp_path: Path, monkeypatch) -> None:
    lock = tmp_path / "machine_lock.json"
    monkeypatch.setattr(machine_lock, "lock_path", lambda: lock)
    monkeypatch.setattr(machine_lock, "current_fingerprint", lambda: "host-a")
    machine_lock.check_or_bind()
    monkeypatch.setattr(machine_lock, "current_fingerprint", lambda: "host-b")
    status = machine_lock.check_or_bind()
    assert not status.ok
    assert status.message == machine_lock.MISMATCH_MESSAGE
