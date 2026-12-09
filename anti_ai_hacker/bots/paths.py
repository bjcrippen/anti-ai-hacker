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
    Append-only JSONL of miss / FP / FN / error / version-mismatch reports.

    Research + feedback intake uses rows with ``research_eligible: true``
    (install-time consent approved) and ``processed_by_research: false``.
    Deny consent keeps local logs only and does not block product use.
    Major → out-of-cycle PR; minor → daily 2 PM Pacific — auto-merge after
    viability when consented. App never network-uploads these rows.
    """
    return logs_dir() / "miss_telemetry.jsonl"


def feedback_actions_path() -> Path:
    """Append-only JSONL of feedback-loop actions (ingest → classify → plan)."""
    return logs_dir() / "feedback_actions.jsonl"


def miss_research_queue_path() -> Path:
    """
    Durable research queue written by the miss-telemetry triage bot.

    Export / inbox → triage → this JSONL (major/minor tracks). Daytime
    research and coding agents consume ``status: queued`` rows. Never a
    silent product merge by itself.
    """
    return logs_dir() / "miss_research_queue.jsonl"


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


def local_mirror_dir() -> Path:
    """
    Owner-machine authority mirror (Windows: under LocalAppData).

    Cloud Agents VMs are not the user's PC — this path is for the installed
    product host. Same location as ``anti_ai_hacker.ui.local_mirror``:
    ``%LOCALAPPDATA%\\AntiAIHacker\\local_mirror`` (override
    ``ANTI_AI_HACKER_LOCAL_MIRROR``).
    """
    override = (
        os.environ.get("ANTI_AI_HACKER_LOCAL_MIRROR", "").strip()
        or os.environ.get("ANTI_AI_HACKER_MIRROR_ROOT", "").strip()
    )
    if override:
        path = Path(override)
    else:
        path = app_data_dir() / "local_mirror"
    path.mkdir(parents=True, exist_ok=True)
    return path


def quarantine_dir() -> Path:
    """
    Recoverable quarantine root for installed-threat containment.

    Windows default: ``%LOCALAPPDATA%\\AntiAIHacker\\quarantine``.
    Override: ``ANTI_AI_HACKER_QUARANTINE``.
    """
    override = os.environ.get("ANTI_AI_HACKER_QUARANTINE", "").strip()
    if override:
        path = Path(override)
    else:
        path = app_data_dir() / "quarantine"
    path.mkdir(parents=True, exist_ok=True)
    return path


def threat_intel_cache_dir() -> Path:
    """
    Cache for public NVD/KEV/advisory JSON used by containment live xref.

    Not under ``local_mirror/`` — never writes authority/config. Override:
    ``ANTI_AI_HACKER_THREAT_INTEL_CACHE``.
    """
    override = os.environ.get("ANTI_AI_HACKER_THREAT_INTEL_CACHE", "").strip()
    if override:
        path = Path(override)
    else:
        path = app_data_dir() / "threat_intel_cache"
    path.mkdir(parents=True, exist_ok=True)
    return path


def package_dynamic_patterns_dir() -> Path:
    """Repo-shipped dynamic patterns (checked into source for demos/tests)."""
    return Path(__file__).resolve().parents[1] / "data" / "dynamic_patterns"
