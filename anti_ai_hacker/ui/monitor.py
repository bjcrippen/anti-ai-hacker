"""
Background synthetic evaluation monitor for the tray UI.

Reuses the existing EvaluationLoop / Defender without changing detection logic.
"""

from __future__ import annotations

import threading
import time

from anti_ai_hacker.defender import Defender
from anti_ai_hacker.evaluation import EvaluationLoop
from anti_ai_hacker.models import Verdict
from anti_ai_hacker.ui.improvement_log import log_eval_result
from anti_ai_hacker.ui.status_store import StatusStore


class EvalMonitor:
    """Periodically run a synthetic eval round and publish status."""

    def __init__(self, store: StatusStore, interval_sec: float = 30.0) -> None:
        self.store = store
        self.interval_sec = interval_sec
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="aah-eval-monitor", daemon=True
        )
        self._thread.start()

    def stop(self, join_timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=join_timeout)

    def run_once(self) -> None:
        # Tray builds enable allow-on-prompt for unknown process metadata.
        loop = EvaluationLoop(defender=Defender(prompt_unknown=True))
        result = loop.run_round(1)
        metrics = result.metrics
        blocked_ids = [
            c.sample_id for c in metrics.details if c.verdict == Verdict.BLOCK
        ]
        by_pattern = {
            p.pattern: {
                # classified == total samples scored for this pattern
                "classified": p.total,
                "total": p.total,
                "attack_like": p.attack_like,
                "blocked": p.blocked_attack_like,
                "slipped": p.slipped_through,
            }
            for p in metrics.by_pattern
        }
        self.store.record_eval(
            total=metrics.total,
            blocked=metrics.blocked,
            slipped=metrics.slipped_through,
            false_positives=metrics.false_positives,
            detection_rate=metrics.detection_rate,
            false_positive_rate=metrics.false_positive_rate,
            by_pattern=by_pattern,
            blocked_sample_ids=blocked_ids[:20],
        )
        log_eval_result(
            total=metrics.total,
            blocked=metrics.blocked,
            slipped=metrics.slipped_through,
            false_positives=metrics.false_positives,
            detection_rate=metrics.detection_rate,
            false_positive_rate=metrics.false_positive_rate,
            by_pattern=by_pattern,
        )

    def _run(self) -> None:
        # Immediate first pass so the status window is not empty.
        try:
            self.run_once()
        except Exception as exc:  # noqa: BLE001 — UI resilience
            self.store.add_event("error", f"eval failed: {exc}")
        while not self._stop.wait(self.interval_sec):
            if not self.store.is_running():
                break
            try:
                self.run_once()
            except Exception as exc:  # noqa: BLE001
                self.store.add_event("error", f"eval failed: {exc}")
