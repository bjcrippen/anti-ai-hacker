"""Tests for demo 7-day trial gate (no UI bypass)."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

from anti_ai_hacker.ui import trial


def test_first_run_creates_config(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "AntiAIHackerDemo" / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    status = trial.check_trial(today=date(2026, 1, 1))
    assert status.active
    assert not status.expired
    assert status.days_remaining == 7
    assert path.is_file()
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw[trial.FIRST_RUN_KEY] == "2026-01-01"


def test_remaining_days_and_expiry(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    trial.check_trial(today=date(2026, 3, 1))

    mid = trial.check_trial(today=date(2026, 3, 4))
    assert mid.active
    assert mid.days_remaining == 4
    assert "day(s) remaining" in mid.message

    # Existing first_run_date must not be rewritten.
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw[trial.FIRST_RUN_KEY] == "2026-03-01"

    expired = trial.check_trial(today=date(2026, 3, 8))
    assert expired.expired
    assert not expired.active
    assert expired.days_remaining == 0
    assert expired.message == trial.EXPIRED_MESSAGE


def test_trial_not_reset_on_later_launch(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    first = date(2026, 5, 1)
    trial.check_trial(today=first)
    later = trial.check_trial(today=first + timedelta(days=2))
    assert later.first_run_date == first
    assert later.days_remaining == 5
