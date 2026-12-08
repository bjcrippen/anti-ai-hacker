"""Filesystem locations for bot logs, toggles, and backups."""

from __future__ import annotations

import os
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


def miss_telemetry_path() -> Path:
    """
    Append-only JSONL of LiveThreatMonitor miss / FP / FN reports.

    Daytime research bots read pending rows (``processed_by_research: false``).
    Major severity → immediate out-of-cycle build PR after viability, then
    auto-merge to main. Minor → daily 5 PM Pacific build track, then auto-merge
    when that build's viability passes.
    """
    return logs_dir() / "miss_telemetry.jsonl"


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
    path = app_data_dir() / "rule_overrides.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def dynamic_patterns_dir() -> Path:
    path = app_data_dir() / "dynamic_patterns"
    path.mkdir(parents=True, exist_ok=True)
    return path


def package_dynamic_patterns_dir() -> Path:
    """Repo-shipped dynamic patterns (checked into source for demos/tests)."""
    return Path(__file__).resolve().parents[1] / "data" / "dynamic_patterns"
