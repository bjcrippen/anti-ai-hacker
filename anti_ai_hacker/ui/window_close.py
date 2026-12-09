"""
Reliable Tk window close helpers.

Windows + pystray often open Status / dialogs on short-lived threads while
tray callbacks and updater workers create additional Tk roots. A raw
``destroy()`` from the wrong thread, during a modal grab, or while an
``after`` poll is mid-flight leaves the chrome X looking stuck.

These helpers always:
1. Release modal grabs
2. Quit the local mainloop when requested
3. Destroy the widget (swallowing Tcl errors)
4. Never raise back into callers (close must remain responsive)
"""

from __future__ import annotations

from typing import Any, Callable


def release_grabs(root: Any) -> None:
    """Drop any grab held by ``root`` or its descendants."""
    if root is None:
        return
    try:
        grabber = root.grab_current()
    except Exception:  # noqa: BLE001
        grabber = None
    if grabber is not None:
        try:
            grabber.grab_release()
        except Exception:  # noqa: BLE001
            pass
    try:
        root.grab_release()
    except Exception:  # noqa: BLE001
        pass


def safe_destroy(root: Any, *, quit_mainloop: bool = True) -> None:
    """
    Tear down a Tk / Toplevel without raising.

    Prefer calling this on the thread that owns ``root``. Callers that may be
    cross-thread should marshal via ``root.after(0, ...)`` first (see
    ``StatusWindow.close``).
    """
    if root is None:
        return

    release_grabs(root)

    if quit_mainloop:
        try:
            root.quit()
        except Exception:  # noqa: BLE001
            pass

    try:
        root.destroy()
    except Exception:  # noqa: BLE001
        pass


def schedule_safe_destroy(root: Any, *, quit_mainloop: bool = True) -> None:
    """
    Destroy on the widget's event queue when possible.

    Used when Close may be invoked off the Tk thread (tray Exit / shutdown).
    Falls back to immediate ``safe_destroy`` if ``after`` is unavailable.
    """
    if root is None:
        return

    def _run() -> None:
        safe_destroy(root, quit_mainloop=quit_mainloop)

    try:
        root.after(0, _run)
    except Exception:  # noqa: BLE001
        _run()


def bind_close_protocol(
    root: Any,
    on_close: Callable[[], None] | None = None,
) -> None:
    """Wire WM_DELETE_WINDOW to ``on_close`` or ``safe_destroy``."""
    if root is None:
        return
    handler = on_close or (lambda: safe_destroy(root))
    try:
        root.protocol("WM_DELETE_WINDOW", handler)
    except Exception:  # noqa: BLE001
        pass
