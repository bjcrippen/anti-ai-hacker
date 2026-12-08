"""
7-day trial gate for the demo/publishing build.

First launch records today's date. The same build version never overwrites
``first_run_date``. When the exe ``__version__`` changes vs the stored
``last_version``, ``first_run_date`` is reset to today (fresh 7-day trial)
and ``last_version`` is updated.

Personal builds do not use this module (no trial).
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

from anti_ai_hacker import __version__

TRIAL_DAYS = 7
CONFIG_FILENAME = "demo_trial.json"
# JSON key holding the first-run ISO date (YYYY-MM-DD).
FIRST_RUN_KEY = "first_run_date"
LAST_VERSION_KEY = "last_version"
PRODUCT_DIRNAME = "AntiAIHackerDemo"

EXPIRED_MESSAGE = "trial has expired, program will not run"


@dataclass(frozen=True)
class TrialStatus:
    active: bool
    expired: bool
    first_run_date: date
    days_remaining: int
    config_path: Path
    message: str
    last_version: str = ""


def config_path() -> Path:
    """Prefer %LOCALAPPDATA%\\AntiAIHackerDemo\\demo_trial.json; else next to exe."""
    local = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CONFIG_HOME")
    if local:
        return Path(local) / PRODUCT_DIRNAME / CONFIG_FILENAME
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / CONFIG_FILENAME
    return Path.cwd() / CONFIG_FILENAME


def _write_trial(path: Path, first: date, version: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        FIRST_RUN_KEY: first.isoformat(),
        LAST_VERSION_KEY: version,
        "trial_days": TRIAL_DAYS,
        "updated_at": datetime.now().isoformat(timespec="seconds"),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _read_or_create(
    path: Path,
    today: date | None = None,
    version: str | None = None,
) -> tuple[date, str]:
    """
    Return (first_run_date, last_version).

    - New file: write today + current version.
    - Same version: keep existing first_run_date (never overwrite for same version).
    - Version change: overwrite first_run_date with today; store new last_version.
    """
    today = today or date.today()
    version = version or __version__

    if path.is_file():
        raw = json.loads(path.read_text(encoding="utf-8"))
        stored_version = str(raw.get(LAST_VERSION_KEY) or "")
        value = raw.get(FIRST_RUN_KEY)

        if stored_version != version:
            # New exe version → fresh 7-day trial window.
            _write_trial(path, today, version)
            return today, version

        if not value:
            # Same version but missing date — treat as first run for this version.
            _write_trial(path, today, version)
            return today, version

        # Same version: never overwrite first_run_date.
        # Backfill last_version if an older file lacked it.
        if not stored_version:
            first = date.fromisoformat(str(value))
            _write_trial(path, first, version)
            return first, version
        return date.fromisoformat(str(value)), version

    _write_trial(path, today, version)
    return today, version


def check_trial(
    today: date | None = None,
    version: str | None = None,
) -> TrialStatus:
    """Load/create trial config and return remaining/expired status."""
    today = today or date.today()
    version = version or __version__
    path = config_path()
    first, last_version = _read_or_create(path, today=today, version=version)
    expiry = first + timedelta(days=TRIAL_DAYS)
    # Inclusive window: day 0 .. day 6 active; day 7+ expired.
    days_used = (today - first).days
    days_remaining = max(0, TRIAL_DAYS - days_used)
    expired = days_used >= TRIAL_DAYS or today >= expiry
    if expired:
        return TrialStatus(
            active=False,
            expired=True,
            first_run_date=first,
            days_remaining=0,
            config_path=path,
            message=EXPIRED_MESSAGE,
            last_version=last_version,
        )
    return TrialStatus(
        active=True,
        expired=False,
        first_run_date=first,
        days_remaining=days_remaining,
        config_path=path,
        message=f"Trial: {days_remaining} day(s) remaining",
        last_version=last_version,
    )
