"""
Schedule helpers: in-process 24h loop + Windows Task Scheduler registration script.

The tray runtime starts the loop when research/update toggles are enabled.
"""

from __future__ import annotations

import threading
import time
from typing import Callable

from anti_ai_hacker.bots.research_bot import run_research_once
from anti_ai_hacker.bots.toggles import load_toggles
from anti_ai_hacker.bots.update_bot import run_update_once

DAY_SECONDS = 24 * 60 * 60


class BotScheduler:
    """Background 24h loop respecting independent tray toggles."""

    def __init__(self, interval_sec: float = DAY_SECONDS) -> None:
        self.interval_sec = interval_sec
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_research: dict | None = None
        self.last_update: list | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop, name="aah-bot-scheduler", daemon=True
        )
        self._thread.start()

    def stop(self, join_timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=join_timeout)

    def run_cycle(self) -> None:
        toggles = load_toggles()
        if toggles.research_bot:
            self.last_research = run_research_once()
        if toggles.update_bot:
            # Chains off research log (pending new_pattern_added rows).
            self.last_update = run_update_once()

    def _loop(self) -> None:
        # Small startup delay so tray UI is ready.
        if self._stop.wait(2.0):
            return
        while not self._stop.is_set():
            try:
                self.run_cycle()
            except Exception:  # noqa: BLE001
                # Keep the loop alive; details land in bot logs when available.
                pass
            if self._stop.wait(self.interval_sec):
                break


def windows_task_xml_hint(python_exe: str, repo_root: str) -> str:
    """Return a schtasks command hint for daily research+update."""
    return (
        f'schtasks /Create /TN "AntiAIHacker\\DailyBots" /SC DAILY /ST 03:00 '
        f'/TR "\\"{python_exe}\\" -m anti_ai_hacker.bots --once" /F'
    )
