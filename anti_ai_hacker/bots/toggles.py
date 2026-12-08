"""Legacy toggle file helper (research/update always on; X posting removed)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from anti_ai_hacker.bots.paths import toggles_path


@dataclass
class BotToggles:
    research_bot: bool = True
    update_bot: bool = True

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


def load_toggles() -> BotToggles:
    path = toggles_path()
    if not path.is_file():
        save_toggles(BotToggles())
        return BotToggles()
    try:
        json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    # Always-on semantics regardless of file contents.
    return BotToggles(research_bot=True, update_bot=True)


def save_toggles(toggles: BotToggles | None = None) -> None:
    path = toggles_path()
    path.write_text(
        json.dumps({"research_bot": True, "update_bot": True}, indent=2) + "\n",
        encoding="utf-8",
    )


def set_toggle(name: str, enabled: bool) -> BotToggles:
    return load_toggles()


def toggle(name: str) -> BotToggles:
    return load_toggles()
