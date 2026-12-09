"""
Dedicated updater progress pop-up (separate Tk window).

Shown only after existing check-for-updates logic finds a **newer** release
(``UpdateCheckResult.newer`` / ``is_newer``). Never opened when already
up to date. Progress is not embedded in Status / tray panels.

Determinate ``ttk.Progressbar`` when byte totals are known; indeterminate
when not. After install progress finishes, the same pop-up path drives
graceful shutdown + relaunch via ``apply_update_and_restart``.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from anti_ai_hacker.ui.theme import COLORS, FONTS, SPACING, apply_window_theme
from anti_ai_hacker.ui.window_close import bind_close_protocol, safe_destroy

ProgressCallback = Callable[["ProgressEvent"], None]


@dataclass(frozen=True)
class ProgressEvent:
    """One progress tick for download / verify / install / restart."""

    phase: str
    message: str
    bytes_done: int | None = None
    bytes_total: int | None = None

    @property
    def determinate(self) -> bool:
        return (
            self.bytes_total is not None
            and self.bytes_total > 0
            and self.bytes_done is not None
        )

    @property
    def fraction(self) -> float:
        if not self.determinate:
            return 0.0
        total = float(self.bytes_total or 0)
        if total <= 0:
            return 0.0
        return max(0.0, min(1.0, float(self.bytes_done or 0) / total))


class ProgressUI(Protocol):
    """Headless-friendly surface for updater progress."""

    def open(self, *, title: str, subtitle: str = "") -> None: ...

    def update(self, event: ProgressEvent) -> None: ...

    def close(self) -> None: ...


class RecordingProgressUI:
    """Test double: records open/update/close without creating a display."""

    def __init__(self) -> None:
        self.opened: list[tuple[str, str]] = []
        self.events: list[ProgressEvent] = []
        self.closed = 0
        self.is_open = False

    def open(self, *, title: str, subtitle: str = "") -> None:
        self.is_open = True
        self.opened.append((title, subtitle))

    def update(self, event: ProgressEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        self.is_open = False
        self.closed += 1


class NullProgressUI:
    """No-op progress surface when no display / headless CI."""

    def open(self, *, title: str, subtitle: str = "") -> None:
        return None

    def update(self, event: ProgressEvent) -> None:
        return None

    def close(self) -> None:
        return None


class UpdateProgressPopup:
    """
    Modal-style progress window on its own Tk root / Toplevel.

    Safe to construct from updater worker threads (same pattern as
    ``tk_dialog_root`` / messagebox prompts). Call ``pump`` between
    download chunks so the bar paints without a nested mainloop.
    """

    TITLE_DOWNLOAD = "Anti AI Hacker — Downloading update"
    TITLE_INSTALL = "Anti AI Hacker — Installing update"

    def __init__(self, parent: Any | None = None) -> None:
        self.parent = parent
        self.root: Any | None = None
        self._owns_root = False
        self._bar: Any | None = None
        self._status: Any | None = None
        self._detail: Any | None = None
        self._mode = "determinate"
        self._opened = False

    def open(self, *, title: str, subtitle: str = "") -> None:
        if self._opened:
            self._set_labels(title, subtitle)
            self.pump()
            return
        try:
            import tkinter as tk
            from tkinter import ttk
        except Exception:  # noqa: BLE001
            return

        try:
            if self.parent is not None:
                win: Any = tk.Toplevel(self.parent)
                try:
                    win.transient(self.parent)
                except tk.TclError:
                    pass
                self._owns_root = False
            else:
                win = tk.Tk()
                self._owns_root = True
            self.root = win
            win.title(title)
            win.geometry("420x140")
            win.minsize(360, 120)
            win.resizable(False, False)
            try:
                win.attributes("-topmost", True)
            except tk.TclError:
                pass
            apply_window_theme(win)
            try:
                style = ttk.Style(win)
                style.configure(
                    "Update.Horizontal.TProgressbar",
                    troughcolor=COLORS["border"],
                    background=COLORS["accent"],
                    lightcolor=COLORS["accent"],
                    darkcolor=COLORS["accent"],
                )
            except Exception:  # noqa: BLE001
                pass

            pad = SPACING["window"]
            frame = ttk.Frame(win, padding=pad)
            frame.pack(fill=tk.BOTH, expand=True)

            self._status = ttk.Label(frame, text=title, style="Title.TLabel")
            self._status.pack(anchor=tk.W)

            self._detail = ttk.Label(
                frame,
                text=subtitle or "Preparing…",
                style="Muted.TLabel",
                wraplength=380,
            )
            self._detail.pack(anchor=tk.W, pady=(SPACING["tight"], SPACING["section"]))

            self._bar = ttk.Progressbar(
                frame,
                orient=tk.HORIZONTAL,
                mode="determinate",
                maximum=100,
                style="Update.Horizontal.TProgressbar",
            )
            self._bar.pack(fill=tk.X, pady=(0, SPACING["tight"]))
            self._mode = "determinate"

            # Chrome X dismisses the pop-up only — download/install continues
            # on the worker. Never leave an unresponsive modal shell.
            bind_close_protocol(win, self.close)

            try:
                win.deiconify()
                win.lift()
                win.focus_force()
            except tk.TclError:
                pass
            self._opened = True
            self.pump()
        except Exception:  # noqa: BLE001 — never block updates on UI failure
            self.close()

    def _set_labels(self, title: str, subtitle: str) -> None:
        if self.root is not None:
            try:
                self.root.title(title)
            except Exception:  # noqa: BLE001
                pass
        if self._status is not None and title:
            try:
                self._status.configure(text=title)
            except Exception:  # noqa: BLE001
                pass
        if self._detail is not None and subtitle:
            try:
                self._detail.configure(text=subtitle)
            except Exception:  # noqa: BLE001
                pass

    def update(self, event: ProgressEvent) -> None:
        if not self._opened or self._bar is None:
            return
        try:
            if event.determinate:
                if self._mode != "determinate":
                    self._bar.stop()
                    self._bar.configure(mode="determinate", maximum=100)
                    self._mode = "determinate"
                self._bar["value"] = event.fraction * 100.0
            else:
                if self._mode != "indeterminate":
                    self._bar.configure(mode="indeterminate")
                    self._bar.start(12)
                    self._mode = "indeterminate"
            detail = event.message
            if event.determinate and event.bytes_total:
                done = int(event.bytes_done or 0)
                total = int(event.bytes_total)
                detail = f"{event.message} ({_format_bytes(done)} / {_format_bytes(total)})"
            if self._detail is not None:
                self._detail.configure(text=detail)
            self.pump()
        except Exception:  # noqa: BLE001
            pass

    def pump(self) -> None:
        if self.root is None:
            return
        try:
            self.root.update_idletasks()
            self.root.update()
        except Exception:  # noqa: BLE001
            pass

    def close(self) -> None:
        root = self.root
        bar = self._bar
        mode = self._mode
        self.root = None
        self._bar = None
        self._status = None
        self._detail = None
        self._opened = False
        if root is None:
            return
        try:
            if mode == "indeterminate" and bar is not None:
                bar.stop()
        except Exception:  # noqa: BLE001
            pass
        safe_destroy(root, quit_mainloop=self._owns_root)


def _format_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.1f} MB"


def should_show_progress_popup(*, newer: bool, asset_present: bool) -> bool:
    """
    Gate for the progress pop-up.

    True only when check-for-updates already decided a newer asset exists.
    Up-to-date / missing-asset / failed checks must not open the pop-up.
    """
    return bool(newer and asset_present)


def make_progress_ui(
    *,
    ui_factory: Callable[[], ProgressUI] | None = None,
) -> ProgressUI:
    """Build the real Tk pop-up, or a caller-supplied test double."""
    if ui_factory is not None:
        return ui_factory()
    # Prefer a real pop-up; fall back to no-op when Tk/display is unavailable
    # so download/install still proceeds (headless CI / SSH without DISPLAY).
    try:
        import tkinter as tk  # noqa: F401

        return UpdateProgressPopup()
    except Exception:  # noqa: BLE001
        return NullProgressUI()


def stage_update_with_progress(
    asset: Any,
    *,
    ui: ProgressUI | None = None,
    ui_factory: Callable[[], ProgressUI] | None = None,
    stage_fn: Callable[..., Path] | None = None,
) -> Path:
    """
    Download/verify with a dedicated progress pop-up.

    Caller must only invoke this after ``should_show_progress_popup`` is True
    (newer release detected). ``stage_fn`` defaults to app_updater.stage_update.
    """
    from anti_ai_hacker.ui import app_updater

    progress_ui = ui or make_progress_ui(ui_factory=ui_factory)
    stage = stage_fn or app_updater.stage_update
    title = UpdateProgressPopup.TITLE_DOWNLOAD
    subtitle = f"{getattr(asset, 'tag', '?')} — {getattr(asset, 'name', 'update')}"
    progress_ui.open(title=title, subtitle=subtitle)
    try:
        progress_ui.update(
            ProgressEvent(
                phase="download",
                message="Starting download…",
                bytes_done=0,
                bytes_total=int(getattr(asset, "size", 0) or 0) or None,
            )
        )
        return stage(asset, on_progress=progress_ui.update)
    finally:
        progress_ui.close()


def install_update_with_progress(
    staged: Path,
    *,
    ui: ProgressUI | None = None,
    ui_factory: Callable[[], ProgressUI] | None = None,
    shutdown_hook: Callable[[], None] | None = None,
    status_store: Any | None = None,
    apply_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Show install progress in the pop-up, then close the prior app and launch
    the new build via ``apply_update_and_restart`` (graceful shutdown + relaunch).
    """
    from anti_ai_hacker.ui import app_updater

    progress_ui = ui or make_progress_ui(ui_factory=ui_factory)
    apply = apply_fn or app_updater.apply_update_and_restart
    progress_ui.open(
        title=UpdateProgressPopup.TITLE_INSTALL,
        subtitle="Closing the previous version and launching the new one…",
    )
    try:
        progress_ui.update(
            ProgressEvent(
                phase="install",
                message="Preparing install — stopping older instances…",
            )
        )
        progress_ui.update(
            ProgressEvent(
                phase="restart",
                message="Installing and launching the new version…",
            )
        )
        result = apply(
            staged,
            shutdown_hook=shutdown_hook,
            status_store=status_store,
        )
        progress_ui.update(
            ProgressEvent(
                phase="restart",
                message="New version launching…",
            )
        )
        return result
    finally:
        progress_ui.close()
