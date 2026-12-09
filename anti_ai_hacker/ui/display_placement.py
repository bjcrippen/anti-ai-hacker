"""Multi-monitor window placement helpers (Windows-first, safe fallbacks).

Status opens on the **second** display by default (monitor index 1). When only
one monitor is present — or enumeration fails — placement falls back to the
primary work area without raising.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from typing import Callable, Sequence

# Prefer the second physical display; fall back to primary (index 0).
DEFAULT_STATUS_MONITOR_INDEX = 1
_DEFAULT_MARGIN_PX = 48
_SIZE_RE = re.compile(r"^(\d+)x(\d+)$", re.IGNORECASE)


@dataclass(frozen=True)
class MonitorRect:
    """Inclusive pixel bounds of a monitor work area (virtual-desktop coords)."""

    left: int
    top: int
    right: int
    bottom: int
    is_primary: bool = False

    @property
    def width(self) -> int:
        return max(0, self.right - self.left)

    @property
    def height(self) -> int:
        return max(0, self.bottom - self.top)


def parse_size(size: str) -> tuple[int, int]:
    """Parse a Tk size fragment ``WxH`` into integers."""
    match = _SIZE_RE.match(size.strip())
    if not match:
        raise ValueError(f"expected WxH size string, got {size!r}")
    return int(match.group(1)), int(match.group(2))


def select_monitor(
    monitors: Sequence[MonitorRect],
    preferred_index: int = DEFAULT_STATUS_MONITOR_INDEX,
) -> MonitorRect:
    """Pick preferred monitor, else primary / first, else a safe virtual rect."""
    ordered = _order_monitors(monitors)
    if not ordered:
        return MonitorRect(0, 0, 1920, 1080, is_primary=True)
    if 0 <= preferred_index < len(ordered):
        return ordered[preferred_index]
    for monitor in ordered:
        if monitor.is_primary:
            return monitor
    return ordered[0]


def geometry_on_monitor(
    size: str,
    monitor: MonitorRect,
    *,
    margin: int = _DEFAULT_MARGIN_PX,
) -> str:
    """Build a Tk geometry string ``WxH+X+Y`` inside ``monitor``'s work area."""
    width, height = parse_size(size)
    pad = max(0, margin)
    max_w = max(1, monitor.width - pad)
    max_h = max(1, monitor.height - pad)
    width = min(width, max_w)
    height = min(height, max_h)
    x = monitor.left + pad
    y = monitor.top + pad
    # Keep the full window on this monitor when possible.
    if x + width > monitor.right:
        x = max(monitor.left, monitor.right - width)
    if y + height > monitor.bottom:
        y = max(monitor.top, monitor.bottom - height)
    return f"{width}x{height}+{x}+{y}"


def list_monitors(
    enumerator: Callable[[], Sequence[MonitorRect]] | None = None,
) -> list[MonitorRect]:
    """Enumerate connected monitors; never raises — returns at least one rect."""
    try:
        if enumerator is not None:
            found = list(enumerator())
        else:
            found = _default_enumerate()
    except Exception:
        found = []
    ordered = _order_monitors(found)
    if ordered:
        return ordered
    return [MonitorRect(0, 0, 1920, 1080, is_primary=True)]


def status_window_geometry(
    size: str,
    *,
    preferred_index: int = DEFAULT_STATUS_MONITOR_INDEX,
    monitors: Sequence[MonitorRect] | None = None,
    margin: int = _DEFAULT_MARGIN_PX,
) -> str:
    """Geometry for Status: prefer second screen, else primary, never crash."""
    try:
        rects = list(monitors) if monitors is not None else list_monitors()
        chosen = select_monitor(rects, preferred_index)
        return geometry_on_monitor(size, chosen, margin=margin)
    except Exception:
        # Absolute last resort — size only (Tk places on primary).
        try:
            width, height = parse_size(size)
            return f"{width}x{height}"
        except Exception:
            return size


def _order_monitors(monitors: Sequence[MonitorRect]) -> list[MonitorRect]:
    """Primary first, then left-to-right / top-to-bottom for stable indices."""
    return sorted(
        monitors,
        key=lambda m: (not m.is_primary, m.left, m.top, m.right, m.bottom),
    )


def _default_enumerate() -> list[MonitorRect]:
    if sys.platform == "win32":
        win = _enumerate_win32()
        if win:
            return win
    return _enumerate_fallback_primary()


def _enumerate_win32() -> list[MonitorRect]:
    """Windows: ``EnumDisplayMonitors`` + ``GetMonitorInfoW`` (work area)."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32

    class RECT(ctypes.Structure):
        _fields_ = [
            ("left", wintypes.LONG),
            ("top", wintypes.LONG),
            ("right", wintypes.LONG),
            ("bottom", wintypes.LONG),
        ]

    class MONITORINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("rcMonitor", RECT),
            ("rcWork", RECT),
            ("dwFlags", wintypes.DWORD),
        ]

    MONITORINFOF_PRIMARY = 0x00000001
    found: list[MonitorRect] = []

    MonitorEnumProc = ctypes.WINFUNCTYPE(
        wintypes.BOOL,
        wintypes.HMONITOR,
        wintypes.HDC,
        ctypes.POINTER(RECT),
        wintypes.LPARAM,
    )

    def _callback(hmonitor, _hdc, _lprect, _lparam):  # type: ignore[no-untyped-def]
        info = MONITORINFO()
        info.cbSize = ctypes.sizeof(MONITORINFO)
        if not user32.GetMonitorInfoW(hmonitor, ctypes.byref(info)):
            return True
        work = info.rcWork
        found.append(
            MonitorRect(
                int(work.left),
                int(work.top),
                int(work.right),
                int(work.bottom),
                is_primary=bool(info.dwFlags & MONITORINFOF_PRIMARY),
            )
        )
        return True

    # Keep a strong reference for the duration of the native callback.
    enum_proc = MonitorEnumProc(_callback)
    if not user32.EnumDisplayMonitors(None, None, enum_proc, 0):
        return []
    return found


def _enumerate_fallback_primary() -> list[MonitorRect]:
    """Single-monitor fallback via Tk virtual screen metrics when available."""
    try:
        import tkinter as tk

        # Reuse an existing root when present so we do not nest Tk instances.
        existing = getattr(tk, "_default_root", None)
        if existing is not None:
            root = existing
            owned = False
        else:
            root = tk.Tk()
            root.withdraw()
            owned = True
        try:
            left = int(root.winfo_vrootx())
            top = int(root.winfo_vrooty())
            width = int(root.winfo_vrootwidth())
            height = int(root.winfo_vrootheight())
            if width <= 0 or height <= 0:
                width = max(1, int(root.winfo_screenwidth()))
                height = max(1, int(root.winfo_screenheight()))
                left, top = 0, 0
            return [
                MonitorRect(
                    left,
                    top,
                    left + width,
                    top + height,
                    is_primary=True,
                )
            ]
        finally:
            if owned:
                root.destroy()
    except Exception:
        return [MonitorRect(0, 0, 1920, 1080, is_primary=True)]
