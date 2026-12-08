"""Thread-safe live status for the tray window (UI layer only)."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque


@dataclass
class StatusEvent:
    timestamp: float
    kind: str
    detail: str
    client_ip: str = ""


@dataclass
class StatusSnapshot:
    running: bool
    last_eval_at: float | None
    total_classified: int
    blocked: int
    slipped: int
    false_positives: int
    detection_rate: float
    false_positive_rate: float
    blocked_ips: tuple[str, ...]
    recent_events: tuple[StatusEvent, ...]
    by_pattern: dict[str, dict[str, int]] = field(default_factory=dict)


class StatusStore:
    """Holds live counters/events for the status window."""

    def __init__(self, max_events: int = 100, max_ips: int = 50) -> None:
        self._lock = threading.Lock()
        self._running = True
        self._last_eval_at: float | None = None
        self._total = 0
        self._blocked = 0
        self._slipped = 0
        self._false_positives = 0
        self._detection_rate = 0.0
        self._false_positive_rate = 0.0
        self._by_pattern: dict[str, dict[str, int]] = {}
        self._blocked_ips: Deque[str] = deque(maxlen=max_ips)
        self._events: Deque[StatusEvent] = deque(maxlen=max_events)

    def stop(self) -> None:
        with self._lock:
            self._running = False

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def record_eval(
        self,
        *,
        total: int,
        blocked: int,
        slipped: int,
        false_positives: int,
        detection_rate: float,
        false_positive_rate: float,
        by_pattern: dict[str, dict[str, int]],
        blocked_sample_ids: list[str],
    ) -> None:
        with self._lock:
            self._last_eval_at = time.time()
            self._total = total
            self._blocked = blocked
            self._slipped = slipped
            self._false_positives = false_positives
            self._detection_rate = detection_rate
            self._false_positive_rate = false_positive_rate
            self._by_pattern = dict(by_pattern)
            for sample_id in blocked_sample_ids:
                ip = _synthetic_ip(sample_id)
                if ip not in self._blocked_ips:
                    self._blocked_ips.appendleft(ip)
                self._events.appendleft(
                    StatusEvent(
                        timestamp=time.time(),
                        kind="blocked",
                        detail=f"blocked synthetic sample {sample_id}",
                        client_ip=ip,
                    )
                )
            self._events.appendleft(
                StatusEvent(
                    timestamp=time.time(),
                    kind="eval",
                    detail=(
                        f"eval complete: blocked={blocked} slipped={slipped} "
                        f"FPR={false_positive_rate:.2%}"
                    ),
                )
            )

    def add_event(self, kind: str, detail: str, client_ip: str = "") -> None:
        with self._lock:
            self._events.appendleft(
                StatusEvent(
                    timestamp=time.time(),
                    kind=kind,
                    detail=detail,
                    client_ip=client_ip,
                )
            )

    def note_blocked_ip(self, ip: str) -> None:
        with self._lock:
            if ip not in self._blocked_ips:
                self._blocked_ips.appendleft(ip)

    def snapshot(self) -> StatusSnapshot:
        with self._lock:
            return StatusSnapshot(
                running=self._running,
                last_eval_at=self._last_eval_at,
                total_classified=self._total,
                blocked=self._blocked,
                slipped=self._slipped,
                false_positives=self._false_positives,
                detection_rate=self._detection_rate,
                false_positive_rate=self._false_positive_rate,
                blocked_ips=tuple(self._blocked_ips),
                recent_events=tuple(self._events),
                by_pattern=dict(self._by_pattern),
            )


def _synthetic_ip(sample_id: str) -> str:
    """Map a sample id to a deterministic RFC1918-looking display IP (UI only)."""
    digest = hashlib.sha256(sample_id.encode("utf-8")).digest()
    return f"10.{digest[0]}.{digest[1]}.{max(1, digest[2])}"
