"""Thread-safe live status for the tray window (UI layer only)."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque

from anti_ai_hacker.ui.miss_telemetry import new_event_id


@dataclass
class StatusEvent:
    timestamp: float
    kind: str
    detail: str
    client_ip: str = ""
    event_id: str = ""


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
    # LIVE host-signal monitor (distinct from synthetic EvalMonitor).
    live_enabled: bool = True
    live_hit_count: int = 0
    live_hits_by_category: dict[str, int] = field(default_factory=dict)
    last_live_scan_at: float | None = None
    miss_report_count: int = 0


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
        self._live_enabled = True
        self._live_hit_count = 0
        self._live_hits_by_category: dict[str, int] = {}
        self._last_live_scan_at: float | None = None
        self._miss_report_count = 0

    def stop(self) -> None:
        with self._lock:
            self._running = False

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def set_live_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._live_enabled = bool(enabled)

    def is_live_enabled(self) -> bool:
        with self._lock:
            return self._live_enabled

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
                        event_id=new_event_id(),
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
                    event_id=new_event_id(),
                )
            )

    def record_live_hit(
        self,
        *,
        category: str,
        detail: str,
        source: str = "",
        event_id: str | None = None,
    ) -> str:
        """Record a LIVE host-signal hit (not a synthetic eval event)."""
        eid = event_id or new_event_id()
        with self._lock:
            self._live_hit_count += 1
            self._live_hits_by_category[category] = (
                self._live_hits_by_category.get(category, 0) + 1
            )
            kind = f"live_{category}" if category else "live_hit"
            self._events.appendleft(
                StatusEvent(
                    timestamp=time.time(),
                    kind=kind,
                    detail=detail,
                    client_ip=source[:64] if source else "",
                    event_id=eid,
                )
            )
        return eid

    def note_live_scan(self) -> None:
        with self._lock:
            self._last_live_scan_at = time.time()

    def add_event(
        self,
        kind: str,
        detail: str,
        client_ip: str = "",
        event_id: str | None = None,
    ) -> str:
        eid = event_id or new_event_id()
        with self._lock:
            self._events.appendleft(
                StatusEvent(
                    timestamp=time.time(),
                    kind=kind,
                    detail=detail,
                    client_ip=client_ip,
                    event_id=eid,
                )
            )
        return eid

    def note_miss_report(self) -> None:
        with self._lock:
            self._miss_report_count += 1

    def find_event(self, event_id: str) -> StatusEvent | None:
        with self._lock:
            for event in self._events:
                if event.event_id == event_id:
                    return event
        return None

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
                live_enabled=self._live_enabled,
                live_hit_count=self._live_hit_count,
                live_hits_by_category=dict(self._live_hits_by_category),
                last_live_scan_at=self._last_live_scan_at,
                miss_report_count=self._miss_report_count,
            )


def _synthetic_ip(sample_id: str) -> str:
    """Map a sample id to a deterministic RFC1918-looking display IP (UI only)."""
    digest = hashlib.sha256(sample_id.encode("utf-8")).digest()
    return f"10.{digest[0]}.{digest[1]}.{max(1, digest[2])}"
