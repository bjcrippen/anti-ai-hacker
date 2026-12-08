"""Tests for demo 7-day trial gate (no UI bypass)."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

from anti_ai_hacker.ui import trial


def test_first_run_creates_config(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "AntiAIHackerDemo" / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    status = trial.check_trial(today=date(2026, 1, 1), version="0.1.3")
    assert status.active
    assert not status.expired
    assert status.days_remaining == 7
    assert path.is_file()
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw[trial.FIRST_RUN_KEY] == "2026-01-01"
    assert raw[trial.LAST_VERSION_KEY] == "0.1.3"


def test_remaining_days_and_expiry(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    trial.check_trial(today=date(2026, 3, 1), version="0.1.3")

    mid = trial.check_trial(today=date(2026, 3, 4), version="0.1.3")
    assert mid.active
    assert mid.days_remaining == 4
    assert "day(s) remaining" in mid.message

    # Same version must not rewrite first_run_date.
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw[trial.FIRST_RUN_KEY] == "2026-03-01"
    assert raw[trial.LAST_VERSION_KEY] == "0.1.3"

    expired = trial.check_trial(today=date(2026, 3, 8), version="0.1.3")
    assert expired.expired
    assert not expired.active
    assert expired.days_remaining == 0
    assert expired.message == trial.EXPIRED_MESSAGE


def test_trial_not_reset_on_later_launch_same_version(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    first = date(2026, 5, 1)
    trial.check_trial(today=first, version="0.1.3")
    later = trial.check_trial(today=first + timedelta(days=2), version="0.1.3")
    assert later.first_run_date == first
    assert later.days_remaining == 5
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw[trial.FIRST_RUN_KEY] == "2026-05-01"


def test_version_change_resets_first_run_date(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    trial.check_trial(today=date(2026, 6, 1), version="0.1.3")
    # Advance clock; same version still expired/near end.
    late = trial.check_trial(today=date(2026, 6, 10), version="0.1.3")
    assert late.expired

    # New version → overwrite first_run_date with today, fresh 7 days.
    fresh = trial.check_trial(today=date(2026, 6, 10), version="0.1.4")
    assert fresh.active
    assert not fresh.expired
    assert fresh.days_remaining == 7
    assert fresh.first_run_date == date(2026, 6, 10)
    assert fresh.last_version == "0.1.4"
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw[trial.FIRST_RUN_KEY] == "2026-06-10"
    assert raw[trial.LAST_VERSION_KEY] == "0.1.4"
