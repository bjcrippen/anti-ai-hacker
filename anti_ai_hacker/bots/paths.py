"""Filesystem locations for bot logs, toggles, backups, and credentials."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def app_data_dir() -> Path:
    """Prefer Windows LocalAppData; else ~/.anti_ai_hacker; else CWD."""
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "AntiAIHacker"
    home = Path.home() / ".anti_ai_hacker"
    return home


def logs_dir() -> Path:
    path = app_data_dir() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def research_log_path() -> Path:
    return logs_dir() / "research.jsonl"


def update_log_path() -> Path:
    return logs_dir() / "update.jsonl"


def toggles_path() -> Path:
    path = app_data_dir() / "bot_toggles.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def backups_dir() -> Path:
    path = app_data_dir() / "rule_backups"
    path.mkdir(parents=True, exist_ok=True)
    return path


def rule_overrides_path() -> Path:
    """Mutable defender rule overlay applied at runtime (and by update bot)."""
    # Prefer package-adjacent writable path under app data; copy seed if needed.
    path = app_data_dir() / "rule_overrides.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def dynamic_patterns_dir() -> Path:
    path = app_data_dir() / "dynamic_patterns"
    path.mkdir(parents=True, exist_ok=True)
    return path


def x_credentials_path() -> Path:
    """User-provided X API credentials — never hardcoded."""
    path = app_data_dir() / "x_credentials.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def package_dynamic_patterns_dir() -> Path:
    """Repo-shipped dynamic patterns (checked into source for demos/tests)."""
    return Path(__file__).resolve().parents[1] / "data" / "dynamic_patterns"
