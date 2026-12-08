"""Independent enable/disable flags for research, update, and X posting bots."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from anti_ai_hacker.bots.paths import toggles_path

# Defaults: all bots OFF until the user enables them from the tray.
DEFAULTS = {
    "research_bot": False,
    "update_bot": False,
    "x_posting": False,
}


@dataclass
class BotToggles:
    research_bot: bool = False
    update_bot: bool = False
    x_posting: bool = False

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


def load_toggles() -> BotToggles:
    path = toggles_path()
    if not path.is_file():
        save_toggles(BotToggles())
        return BotToggles()
    raw = json.loads(path.read_text(encoding="utf-8"))
    return BotToggles(
        research_bot=bool(raw.get("research_bot", False)),
        update_bot=bool(raw.get("update_bot", False)),
        x_posting=bool(raw.get("x_posting", False)),
    )


def save_toggles(toggles: BotToggles) -> None:
    path = toggles_path()
    path.write_text(json.dumps(toggles.to_dict(), indent=2) + "\n", encoding="utf-8")


def set_toggle(name: str, enabled: bool) -> BotToggles:
    toggles = load_toggles()
    if name not in DEFAULTS:
        raise KeyError(f"unknown toggle: {name}")
    setattr(toggles, name, enabled)
    save_toggles(toggles)
    return toggles


def toggle(name: str) -> BotToggles:
    toggles = load_toggles()
    if name not in DEFAULTS:
        raise KeyError(f"unknown toggle: {name}")
    setattr(toggles, name, not bool(getattr(toggles, name)))
    save_toggles(toggles)
    return toggles
