"""Simple quarantine buffer for blocked (non-whitelisted) traffic summaries."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class QuarantineItem:
    timestamp: float
    sample_id: str
    process_name: str
    detail: str
    score: float


class QuarantineBuffer:
    def __init__(self, maxlen: int = 200) -> None:
        self._items: deque[QuarantineItem] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def add(
        self,
        *,
        sample_id: str,
        process_name: str,
        detail: str,
        score: float,
    ) -> None:
        with self._lock:
            self._items.appendleft(
                QuarantineItem(
                    timestamp=time.time(),
                    sample_id=sample_id,
                    process_name=process_name,
                    detail=detail,
                    score=score,
                )
            )

    def list_items(self) -> tuple[QuarantineItem, ...]:
        with self._lock:
            return tuple(self._items)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


# Process-wide buffer used by defender + tray status.
GLOBAL_QUARANTINE = QuarantineBuffer()
