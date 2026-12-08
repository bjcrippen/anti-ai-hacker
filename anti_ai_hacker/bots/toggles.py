"""Bot enable flags.

Research and auto-update bots are always on. This module remains only so any
legacy bot_toggles.json on disk is harmless if read by older tooling.
"""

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
    """Always-on bots; ignore any saved off state from older builds."""
    return BotToggles(research_bot=True, update_bot=True)


def save_toggles(toggles: BotToggles | None = None) -> None:
    path = toggles_path()
    # Persist always-on values so leftover files match current behavior.
    _ = toggles
    always_on = BotToggles(research_bot=True, update_bot=True)
    path.write_text(json.dumps(always_on.to_dict(), indent=2) + "\n", encoding="utf-8")
