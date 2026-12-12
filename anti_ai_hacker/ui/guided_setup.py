"""One-time post-install orientation for Setup / frozen first launch.

After ``AntiAIHacker-*-Setup.exe`` (or a portable frozen EXE) launches, the
app lives in the system tray. Opening Status once on first frozen launch
makes the Start Menu / Finish-page Launch path obvious without changing
later startups.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from anti_ai_hacker.bots.paths import app_data_dir

GUIDED_SETUP_FILENAME = "guided_setup.json"
SCHEMA_VERSION = 1


def guided_setup_path() -> Path:
    path = app_data_dir() / GUIDED_SETUP_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _read_flag() -> dict:
    path = guided_setup_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return raw if isinstance(raw, dict) else {}


def should_open_status_on_launch() -> bool:
    """True once for frozen product builds until Status has been auto-opened."""
    if not getattr(sys, "frozen", False):
        return False
    return not bool(_read_flag().get("status_opened"))


def mark_status_opened() -> None:
    """Persist that the first-run Status orientation already ran."""
    path = guided_setup_path()
    decided_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )
    payload = {
        "schema_version": SCHEMA_VERSION,
        "status_opened": True,
        "opened_at": decided_at,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
