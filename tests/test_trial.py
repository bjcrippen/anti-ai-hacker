"""Tests for demo 7-day trial gate (no UI bypass) + personal isolation."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

from anti_ai_hacker.ui import trial
from anti_ai_hacker.ui.tray_app import TrayApplication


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


def test_resolve_trial_skips_non_demo_without_touching_file(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "AntiAIHackerDemo" / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    monkeypatch.delenv("ANTI_AI_HACKER_PERSONAL", raising=False)

    assert trial.resolve_trial(demo_mode=False, today=date(2026, 6, 1)) is None
    assert not path.exists()

    # Expired demo clock on disk must not affect personal / non-demo resolve.
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                trial.FIRST_RUN_KEY: "2020-01-01",
                "trial_days": 7,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    before = path.read_text(encoding="utf-8")
    assert trial.resolve_trial(demo_mode=False, today=date(2026, 6, 1)) is None
    monkeypatch.setenv("ANTI_AI_HACKER_PERSONAL", "1")
    assert trial.trial_applies(demo_mode=True) is False
    assert trial.resolve_trial(demo_mode=True, today=date(2026, 6, 1)) is None
    assert path.read_text(encoding="utf-8") == before


def test_resolve_trial_demo_still_enforces_clock(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "demo_trial.json"
    monkeypatch.setattr(trial, "config_path", lambda: path)
    monkeypatch.delenv("ANTI_AI_HACKER_PERSONAL", raising=False)
    path.write_text(
        json.dumps({trial.FIRST_RUN_KEY: "2026-01-01", "trial_days": 7}) + "\n",
        encoding="utf-8",
    )
    status = trial.resolve_trial(demo_mode=True, today=date(2026, 1, 10))
    assert status is not None
    assert status.expired


def test_personal_tray_ignores_expired_demo_trial(
    tmp_path: Path, monkeypatch
) -> None:
    """Personal tray must not gate on an expired demo_trial.json."""
    path = tmp_path / "AntiAIHackerDemo" / "demo_trial.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({trial.FIRST_RUN_KEY: "2020-01-01", "trial_days": 7}) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(trial, "config_path", lambda: path)
    monkeypatch.setenv("ANTI_AI_HACKER_PERSONAL", "1")
    monkeypatch.delenv("ANTI_AI_HACKER_DEMO", raising=False)

    app = TrayApplication(demo_mode=False)
    assert app.trial is None
    assert not app.expired
    # Demo clock file must remain (personal does not clear / weaken demo trial).
    assert path.is_file()
    assert json.loads(path.read_text(encoding="utf-8"))[trial.FIRST_RUN_KEY] == (
        "2020-01-01"
    )
