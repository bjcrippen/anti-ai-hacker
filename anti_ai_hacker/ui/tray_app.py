"""
Windows system-tray application (pystray).

Active menu
-----------
- Open Status…
- Get Help…
- Run Eval Now
- Live Threat Monitor (default ON)
- Start on Login (default OFF)
- Exit

Research + auto-update bots run in the background whenever the tray is active
(no user toggles). Live Threat Monitor watches real host signals (processes /
sensitive dirs / local AI ports) separately from the synthetic EvalMonitor.

Expired demo trial menu
-----------------------
- Trial expired… / Get Help… / Exit (grayed tray)
"""

from __future__ import annotations

import threading
from typing import Any

from anti_ai_hacker.bots.scheduler import BotScheduler
from anti_ai_hacker.ui import autostart
from anti_ai_hacker.ui.demo_data import preload_demo_status
from anti_ai_hacker.ui.icon_factory import create_tray_image
from anti_ai_hacker.ui.live_monitor import LiveThreatMonitor
from anti_ai_hacker.ui.live_settings import (
    is_live_monitor_enabled,
    toggle_live_monitor,
)
from anti_ai_hacker.ui.monitor import EvalMonitor
from anti_ai_hacker.ui.status_store import StatusStore
from anti_ai_hacker.ui.status_window import StatusWindow
from anti_ai_hacker.ui.support_dialog import open_support_dialog
from anti_ai_hacker.ui.trial import EXPIRED_MESSAGE, TrialStatus, check_trial


class TrayApplication:
    def __init__(
        self,
        eval_interval_sec: float = 30.0,
        demo_mode: bool = False,
        live_interval_sec: float = 15.0,
    ) -> None:
        self.demo_mode = demo_mode
        self.trial: TrialStatus | None = check_trial() if demo_mode else None
        self.expired = bool(self.trial and self.trial.expired)
        self.store = StatusStore()
        interval = 60.0 if demo_mode else eval_interval_sec
        self.monitor = EvalMonitor(self.store, interval_sec=interval)
        self.live_monitor = LiveThreatMonitor(
            self.store, interval_sec=live_interval_sec
        )
        self.status_window = StatusWindow(
            self.store,
            on_refresh_request=None if self.expired else self.monitor.run_once,
            demo_mode=demo_mode,
            trial=self.trial,
        )
        self.bot_scheduler = BotScheduler()
        self._icon: Any = None

    def run(self) -> None:
        import pystray
        from pystray import MenuItem as Item

        if self.demo_mode and self.expired:
            self.store.add_event("info", EXPIRED_MESSAGE)
            menu = pystray.Menu(
                Item("Trial expired…", self._on_open_status, default=True),
                Item("Get Help…", self._on_get_help),
                pystray.Menu.SEPARATOR,
                Item("Exit", self._on_exit),
            )
            title = "Anti AI Hacker [DEMO] — expired"
            image = create_tray_image(grayed=True)
        else:
            if self.demo_mode:
                preload_demo_status(self.store)
                self.store.add_event(
                    "info",
                    "DEMO MODE ready — synthetic eval for lab scores + Live Threat Monitor for host signals",
                )
                if self.trial:
                    self.store.add_event("info", self.trial.message)
            else:
                self.store.add_event("info", "Anti AI Hacker tray started")

            self.monitor.start()
            self.live_monitor.start()
            self.bot_scheduler.start()
            self.store.add_event(
                "info",
                "Research and auto-update bots running (always on)",
            )

            def autostart_checked(_item: Any) -> bool:
                try:
                    return autostart.is_enabled()
                except Exception:  # noqa: BLE001
                    return False

            def live_checked(_item: Any) -> bool:
                try:
                    return is_live_monitor_enabled()
                except Exception:  # noqa: BLE001
                    return True

            menu = pystray.Menu(
                Item("Open Status…", self._on_open_status, default=True),
                Item("Get Help…", self._on_get_help),
                Item("Run Eval Now", self._on_run_eval),
                Item(
                    "Live Threat Monitor",
                    self._on_toggle_live,
                    checked=live_checked,
                ),
                Item(
                    "Start on Login",
                    self._on_toggle_autostart,
                    checked=autostart_checked,
                ),
                pystray.Menu.SEPARATOR,
                Item("Exit", self._on_exit),
            )
            title = "Anti AI Hacker [DEMO]" if self.demo_mode else "Anti AI Hacker"
            if self.demo_mode and self.trial and self.trial.active:
                title = f"{title} — {self.trial.days_remaining}d left"
            image = create_tray_image()

        self._icon = pystray.Icon(
            "AntiAIHackerDemo" if self.demo_mode else "AntiAIHacker",
            image,
            title,
            menu,
        )
        self._icon.run()

    def _on_open_status(self, _icon: Any = None, _item: Any = None) -> None:
        threading.Thread(
            target=self.status_window.open, name="aah-status-ui", daemon=True
        ).start()

    def _on_get_help(self, _icon: Any = None, _item: Any = None) -> None:
        threading.Thread(
            target=self._open_help_dialog, name="aah-support-ui", daemon=True
        ).start()

    def _open_help_dialog(self) -> None:
        open_support_dialog(demo_mode=self.demo_mode)

    def _on_run_eval(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        threading.Thread(
            target=self._safe_eval, name="aah-manual-eval", daemon=True
        ).start()

    def _on_toggle_live(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        try:
            enabled = toggle_live_monitor()
            self.live_monitor.set_enabled(enabled)
            self.store.add_event(
                "info",
                (
                    "Live Threat Monitor enabled (detection only)"
                    if enabled
                    else "Live Threat Monitor disabled"
                ),
            )
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"live monitor toggle failed: {exc}")

    def _on_toggle_autostart(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        try:
            if not autostart.is_windows():
                self.store.add_event(
                    "info",
                    "Start on Login is only available on Windows builds.",
                )
                return
            enabled = autostart.toggle()
            self.store.add_event(
                "info",
                "Start on Login enabled" if enabled else "Start on Login disabled",
            )
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"autostart toggle failed: {exc}")

    def _on_exit(self, icon: Any = None, _item: Any = None) -> None:
        self.shutdown()
        if icon is not None:
            icon.stop()
        elif self._icon is not None:
            self._icon.stop()

    def _safe_eval(self) -> None:
        try:
            self.monitor.run_once()
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"eval failed: {exc}")

    def shutdown(self) -> None:
        self.store.add_event("info", "Shutting down…")
        self.store.stop()
        self.monitor.stop()
        self.live_monitor.stop()
        self.bot_scheduler.stop()
        self.status_window.close()


def main(demo_mode: bool = False) -> int:
    TrayApplication(demo_mode=demo_mode).run()
    return 0
