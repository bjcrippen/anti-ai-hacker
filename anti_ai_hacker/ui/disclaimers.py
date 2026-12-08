"""
Legal / safety disclaimers shown in tray status, About, and first-run help.

Shared by demo (trial) and personal (machine-locked) builds.
"""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.bots.paths import app_data_dir

# Short line for status / detection stats (near synthetic-only label).
SYNTHETIC_STATUS_LINE = (
    "Lab/synthetic test traffic only · active testing/development · "
    "real-world performance not yet proven · no security tool is guaranteed"
)

# Plain short texts for About / first-run / help.
DISCLAIMER_ITEMS: tuple[tuple[str, str], ...] = (
    (
        "Synthetic testing",
        "This build evaluates lab and synthetic test traffic only. "
        "It is under active testing and development; real-world performance "
        "is not yet proven. No security tool is guaranteed.",
    ),
    (
        "No affiliation",
        "Not affiliated with, endorsed by, or sponsored by any company, "
        "security vendor, operating-system maker, or listed publisher/app.",
    ),
    (
        "May block legitimate software",
        "Classification can block legitimate programs. Review and whitelist "
        "important apps and trusted publishers before relying on this tool.",
    ),
    (
        "Not a replacement for AV/firewall",
        "Not a replacement for commercial antivirus, endpoint protection, "
        "or a properly configured firewall.",
    ),
    (
        "No liability",
        "Provided as-is with no warranty. The authors and distributors accept "
        "no liability for data loss, blocked access, downtime, or security "
        "incidents arising from use or misuse.",
    ),
    (
        "Educational / experimental",
        "Educational and experimental software for research and demonstration. "
        "Not a finished commercial security product.",
    ),
)

ABOUT_TITLE = "Anti AI Hacker — About & disclaimers"

FIRST_RUN_TITLE = "Anti AI Hacker — Please read"


def disclaimer_paragraphs() -> list[str]:
    return [f"{title}: {body}" for title, body in DISCLAIMER_ITEMS]


def disclaimer_plain_text() -> str:
    return "\n\n".join(disclaimer_paragraphs())


def first_run_flag_path() -> Path:
    path = app_data_dir() / "first_run_ack.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def has_acknowledged_first_run() -> bool:
    path = first_run_flag_path()
    if not path.is_file():
        return False
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return bool(raw.get("acknowledged"))
    except (OSError, json.JSONDecodeError, TypeError):
        return False


def acknowledge_first_run() -> None:
    first_run_flag_path().write_text(
        json.dumps({"acknowledged": True, "version": 1}, indent=2) + "\n",
        encoding="utf-8",
    )
