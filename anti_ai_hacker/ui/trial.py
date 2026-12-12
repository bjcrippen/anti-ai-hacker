"""
7-day trial gate for the **demo/publishing** build only.

Personal / non-demo builds must never call ``check_trial`` and must not
inherit, clear, or rewrite ``demo_trial.json``. The public demo EXE keeps its
own clock under ``AntiAIHackerDemo``; personal leaves that file untouched so
demo trial enforcement stays intact.

First demo launch records today's date. The clock is not resettable through
the app. Storage prefers Windows AppData; falls back next to the executable.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

TRIAL_DAYS = 7
CONFIG_FILENAME = "demo_trial.json"
# JSON key holding the first-run ISO date (YYYY-MM-DD).
FIRST_RUN_KEY = "first_run_date"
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


def trial_applies(*, demo_mode: bool) -> bool:
    """True only for the public demo tray — personal never inherits the trial."""
    if os.environ.get("ANTI_AI_HACKER_PERSONAL") == "1":
        return False
    return bool(demo_mode)


def resolve_trial(
    *,
    demo_mode: bool,
    today: date | None = None,
) -> TrialStatus | None:
    """
    Return trial status for demo builds; ``None`` for personal / non-demo.

    Non-demo paths do not read or write ``demo_trial.json`` (no inheritance and
    no clearing of the demo clock).
    """
    if not trial_applies(demo_mode=demo_mode):
        return None
    return check_trial(today=today)


def config_path() -> Path:
    """Prefer %LOCALAPPDATA%\\AntiAIHackerDemo\\demo_trial.json; else next to exe."""
    local = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CONFIG_HOME")
    if local:
        return Path(local) / PRODUCT_DIRNAME / CONFIG_FILENAME
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / CONFIG_FILENAME
    return Path.cwd() / CONFIG_FILENAME


def _read_or_create(path: Path, today: date | None = None) -> date:
    today = today or date.today()
    if path.is_file():
        raw = json.loads(path.read_text(encoding="utf-8"))
        value = raw.get(FIRST_RUN_KEY)
        if not value:
            raise ValueError(f"missing {FIRST_RUN_KEY} in {path}")
        # Never overwrite an existing first_run_date from the app.
        return date.fromisoformat(str(value))

    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        FIRST_RUN_KEY: today.isoformat(),
        "trial_days": TRIAL_DAYS,
        "created_at": datetime.now().isoformat(timespec="seconds"),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return today


def check_trial(today: date | None = None) -> TrialStatus:
    """Load/create demo trial config and return remaining/expired status.

    Call only from demo mode (prefer ``resolve_trial``). Personal builds must
    not invoke this — it would create/read the demo clock.
    """
    today = today or date.today()
    path = config_path()
    first = _read_or_create(path, today=today)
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
        )
    return TrialStatus(
        active=True,
        expired=False,
        first_run_date=first,
        days_remaining=days_remaining,
        config_path=path,
        message=f"Trial: {days_remaining} day(s) remaining",
    )
