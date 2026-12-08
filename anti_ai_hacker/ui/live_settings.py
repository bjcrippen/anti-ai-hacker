"""Persist Live Threat Monitor enable flag (default ON)."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.bots.paths import app_data_dir

# Live host-signal monitor is enabled by default; tray can toggle it off.
DEFAULT_ENABLED = True


def live_settings_path() -> Path:
    path = app_data_dir() / "live_monitor.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def is_live_monitor_enabled() -> bool:
    path = live_settings_path()
    if not path.is_file():
        save_live_monitor_enabled(DEFAULT_ENABLED)
        return DEFAULT_ENABLED
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return DEFAULT_ENABLED
    return bool(raw.get("enabled", DEFAULT_ENABLED))


def save_live_monitor_enabled(enabled: bool) -> bool:
    path = live_settings_path()
    path.write_text(
        json.dumps({"enabled": bool(enabled)}, indent=2) + "\n",
        encoding="utf-8",
    )
    return bool(enabled)


def toggle_live_monitor() -> bool:
    enabled = not is_live_monitor_enabled()
    return save_live_monitor_enabled(enabled)
