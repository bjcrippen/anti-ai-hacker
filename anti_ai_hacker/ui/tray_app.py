"""
Windows system-tray application (pystray).

Active menu
-----------
- Open Status…
- Run Eval Now
- Start on Login (default OFF)
- Research Bot (daily)          ← independent toggle
- Auto-Update Bot               ← independent toggle
- Post Defense Updates to X     ← opt-in, default OFF
- Exit

Expired demo trial menu
-----------------------
- Trial expired… / Exit only (grayed tray)
"""

from __future__ import annotations

import threading
from typing import Any

from anti_ai_hacker.bots.scheduler import BotScheduler
from anti_ai_hacker.bots.toggles import load_toggles, toggle as flip_toggle
from anti_ai_hacker.bots.x_poster import write_credentials_template
from anti_ai_hacker.ui import autostart
from anti_ai_hacker.ui.demo_data import preload_demo_status
from anti_ai_hacker.ui.icon_factory import create_tray_image
from anti_ai_hacker.ui.monitor import EvalMonitor
from anti_ai_hacker.ui.status_store import StatusStore
from anti_ai_hacker.ui.status_window import StatusWindow
from anti_ai_hacker.ui.trial import EXPIRED_MESSAGE, TrialStatus, check_trial


class TrayApplication:
    def __init__(
        self,
        eval_interval_sec: float = 30.0,
        demo_mode: bool = False,
    ) -> None:
        self.demo_mode = demo_mode
        self.trial: TrialStatus | None = check_trial() if demo_mode else None
        self.expired = bool(self.trial and self.trial.expired)
        self.store = StatusStore()
        interval = 60.0 if demo_mode else eval_interval_sec
        self.monitor = EvalMonitor(self.store, interval_sec=interval)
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
                    "DEMO MODE ready — preloaded synthetic detections (no host monitoring)",
                )
                if self.trial:
                    self.store.add_event("info", self.trial.message)
            else:
                self.store.add_event("info", "Anti AI Hacker tray started")

            self.monitor.start()
            self.bot_scheduler.start()
            write_credentials_template()  # ensure path exists; empty by default

            def autostart_checked(_item: Any) -> bool:
                try:
                    return autostart.is_enabled()
                except Exception:  # noqa: BLE001
                    return False

            def research_checked(_item: Any) -> bool:
                return load_toggles().research_bot

            def update_checked(_item: Any) -> bool:
                return load_toggles().update_bot

            def x_checked(_item: Any) -> bool:
                return load_toggles().x_posting

            menu = pystray.Menu(
                Item("Open Status…", self._on_open_status, default=True),
                Item("Run Eval Now", self._on_run_eval),
                Item(
                    "Start on Login",
                    self._on_toggle_autostart,
                    checked=autostart_checked,
                ),
                pystray.Menu.SEPARATOR,
                Item(
                    "Research Bot (daily)",
                    self._on_toggle_research,
                    checked=research_checked,
                ),
                Item(
                    "Auto-Update Bot",
                    self._on_toggle_update,
                    checked=update_checked,
                ),
                Item(
                    "Post Defense Updates to X",
                    self._on_toggle_x,
                    checked=x_checked,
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
        # Note: personal builds use demo_mode=False (no trial / no DEMO banner).
        self._icon.run()

    def _on_open_status(self, _icon: Any = None, _item: Any = None) -> None:
        threading.Thread(
            target=self.status_window.open, name="aah-status-ui", daemon=True
        ).start()

    def _on_run_eval(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        threading.Thread(
            target=self._safe_eval, name="aah-manual-eval", daemon=True
        ).start()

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

    def _on_toggle_research(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        toggles = flip_toggle("research_bot")
        self.store.add_event(
            "info",
            "Research Bot enabled" if toggles.research_bot else "Research Bot disabled",
        )

    def _on_toggle_update(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        toggles = flip_toggle("update_bot")
        self.store.add_event(
            "info",
            "Auto-Update Bot enabled" if toggles.update_bot else "Auto-Update Bot disabled",
        )

    def _on_toggle_x(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        toggles = flip_toggle("x_posting")
        path = write_credentials_template()
        self.store.add_event(
            "info",
            (
                f"X posting enabled — paste credentials into {path}"
                if toggles.x_posting
                else "X posting disabled"
            ),
        )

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
        self.bot_scheduler.stop()
        self.status_window.close()


def main(demo_mode: bool = False) -> int:
    TrayApplication(demo_mode=demo_mode).run()
    return 0
