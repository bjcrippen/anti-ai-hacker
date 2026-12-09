"""
Schedule helpers: in-process 24h loop + Windows Task Scheduler registration script.

Research and auto-update bots always run when the tray/loop is active.
"""

from __future__ import annotations

import threading

from anti_ai_hacker.bots.research_bot import run_research_once
from anti_ai_hacker.bots.update_bot import run_update_once

DAY_SECONDS = 24 * 60 * 60


class BotScheduler:
    """Background 24h loop — research + update + feedback ingest always on."""

    def __init__(self, interval_sec: float = DAY_SECONDS) -> None:
        self.interval_sec = interval_sec
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_research: dict | None = None
        self.last_update: list | None = None
        self.last_feedback: dict | None = None
        self.last_miss_triage: dict | None = None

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
        self.last_research = run_research_once()
        # Chains off research log (pending new_pattern_added rows).
        self.last_update = run_update_once()
        # Consented miss/error/version-mismatch → classify / version sync plans.
        # Never phones home; local-mirror gate blocks auto-ship on divergence.
        from anti_ai_hacker.bots.feedback_loop import process_pending_feedback

        self.last_feedback = process_pending_feedback(apply_version_sync=False)
        # Export → research queue for any remaining consented miss/FP/FN
        # (idempotent; feedback_loop already enqueues during miss_research).
        from anti_ai_hacker.bots.miss_triage import triage_pending_telemetry

        self.last_miss_triage = triage_pending_telemetry(write_note=True)

    def _loop(self) -> None:
        # Run once shortly after start, then every interval.
        self.run_cycle()
        while not self._stop.wait(self.interval_sec):
            self.run_cycle()


def windows_task_xml_hint(python_exe: str, repo_root: str) -> str:
    """One-liner hint for schtasks / Create."""
    return (
        f'schtasks /Create /TN "AntiAIHacker\\DailyBots" /SC DAILY /ST 03:00 '
        f'/TR "\\"{python_exe}\\" -m anti_ai_hacker.bots --once" /F'
    )
