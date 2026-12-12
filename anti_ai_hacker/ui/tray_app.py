"""
Windows system-tray application (pystray).

Active menu (grouped)
---------------------
- Open Status… · Get Help…
- Run lab eval now · Report a miss…
- Check for updates…
- Live Threat Monitor (default ON) · Start on login (default OFF)
- Exit (confirms; keyboard Enter defaults to No so Close-under-tray-load
  cannot silently quit)

Research + rules auto-update bots, and GitHub exe update checks, run in the
background whenever the tray is active (no enable toggles). **Check for updates…**
always shows a visible messagebox for up-to-date / no-asset / check-failed
results (not only a Status log line). When a newer GitHub release asset exists,
the tray cross-checks the local authority mirror
(``local_mirror.authority_allows_remote_apply``) and prompts twice: first
“There's an update… would you like to update?” (including explicit approval
when local mirror does not match), then “Install and restart?” — install only
when both are Yes and only when the remote matches local or the user explicitly
approves a mismatch; No on either leaves the current build unchanged.

Live Threat Monitor watches real host signals (processes / sensitive dirs /
ports / cmdline / UA / canaries) separately from the synthetic EvalMonitor
and surfaces **reactionary Status** — not silent remediation. Slip-class
hits are **held first** (in-app Allow/Deny; no OS kill/firewall); inventory
stays Status-only. Installed-payload hits may also enqueue a containment
offer (quarantine or delete) that never acts without explicit user
confirmation.

Expired demo trial menu
-----------------------
- Trial expired… / Get Help… / Exit (grayed tray)
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

from anti_ai_hacker.bots.scheduler import BotScheduler
from anti_ai_hacker.ui import autostart
from anti_ai_hacker.ui.app_updater import (
    AppUpdateScheduler,
    UpdateCheckResult,
    build_flavor,
    clear_declined_update,
    prompt_update_check_result,
    record_update_declined,
    user_may_apply_remote,
)
from anti_ai_hacker.ui.update_progress import install_update_with_progress
from anti_ai_hacker.ui.demo_data import preload_demo_status
from anti_ai_hacker.ui.icon_factory import create_tray_image
from anti_ai_hacker.bots.paths import miss_telemetry_path
from anti_ai_hacker.ui.access_prompt import (
    AccessGate,
    default_access_gate,
    run_access_prompt,
)
from anti_ai_hacker.ui.containment import (
    Action,
    ContainmentError,
    PermissionRequired,
)
from anti_ai_hacker.ui.containment_candidates import (
    ContainmentOfferQueue,
    default_containment_queue,
)
from anti_ai_hacker.ui.containment_prompt import run_containment_offer
from anti_ai_hacker.ui.live_monitor import LiveThreatMonitor
from anti_ai_hacker.ui.live_settings import (
    is_live_monitor_enabled,
    toggle_live_monitor,
)
from anti_ai_hacker.ui.defender_exclusion import ensure_defender_exclusion
from anti_ai_hacker.ui.guided_setup import (
    mark_status_opened,
    should_open_status_on_launch,
)
from anti_ai_hacker.ui.miss_consent import ensure_miss_consent_interactive
from anti_ai_hacker.ui.miss_telemetry import (
    format_build_track_for_ui,
    record_miss_telemetry,
)
from anti_ai_hacker.ui.monitor import EvalMonitor
from anti_ai_hacker.ui.status_store import StatusStore
from anti_ai_hacker.ui.status_window import StatusWindow
from anti_ai_hacker.ui.support_dialog import open_support_dialog
from anti_ai_hacker.ui.trial import EXPIRED_MESSAGE, TrialStatus, resolve_trial
from anti_ai_hacker.ui.single_instance import release_single_instance
from anti_ai_hacker.ui.update_shutdown import (
    ShutdownSignalWatch,
    clear_shutdown_signal,
    snapshot_status_store,
    save_pre_update_state,
)
from anti_ai_hacker.ui.user_feedback import ask_yes_no, show_error, show_info


class TrayApplication:
    def __init__(
        self,
        eval_interval_sec: float = 30.0,
        demo_mode: bool = False,
        live_interval_sec: float = 15.0,
    ) -> None:
        self.demo_mode = demo_mode
        # Personal / non-demo: resolve_trial returns None and never reads
        # demo_trial.json (no inheritance of the public demo 7-day clock).
        self.trial: TrialStatus | None = resolve_trial(demo_mode=demo_mode)
        self.expired = bool(self.trial and self.trial.expired)
        self.store = StatusStore()
        interval = 60.0 if demo_mode else eval_interval_sec
        self.monitor = EvalMonitor(self.store, interval_sec=interval)
        self.containment_queue: ContainmentOfferQueue = default_containment_queue()
        self.access_gate: AccessGate = default_access_gate()
        self.live_monitor = LiveThreatMonitor(
            self.store,
            interval_sec=live_interval_sec,
            containment_queue=self.containment_queue,
            access_gate=self.access_gate,
        )
        self.status_window = StatusWindow(
            self.store,
            on_refresh_request=None if self.expired else self._refresh_status_surfaces,
            demo_mode=demo_mode,
            trial=self.trial,
        )
        self.bot_scheduler = BotScheduler(on_message=self._bot_status_message)
        flavor = "demo" if demo_mode else build_flavor()
        if os.environ.get("ANTI_AI_HACKER_PERSONAL") == "1":
            flavor = "personal"
        self.app_updater = AppUpdateScheduler(
            on_message=self._updater_message,
            on_update_available=self._on_update_available,
            on_check_result=self._updater_check_result,
            on_prepare_install=self._prepare_install_shutdown,
            status_store=self.store,
            flavor=flavor,
        )
        self._shutdown_watch = ShutdownSignalWatch(on_signal=self._on_external_shutdown)
        self._icon: Any = None
        self._pending_restart = False
        self._shutting_down = False
        # Interactive Exit must confirm (default No) so Win+B / Apps+Enter
        # storms during Status Close cannot silently quit the tray process.
        self._exit_force = False
        self._exit_prompt_busy = False
        self._containment_stop = threading.Event()
        self._containment_thread: threading.Thread | None = None
        self._access_stop = threading.Event()
        self._access_thread: threading.Thread | None = None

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
                    "DEMO MODE ready — Live Threat Monitor watches host signals "
                    "(reactionary Status) + synthetic eval for lab scores",
                )
                if self.trial:
                    self.store.add_event("info", self.trial.message)
            else:
                self.store.add_event(
                    "info",
                    "Anti AI Hacker tray started — reactionary AI-threat Status "
                    "(detect → surface → you confirm)",
                )

            # One-time install/first-run consent. Deny is non-blocking — tray
            # and monitors always start; deny only disables research handoff.
            try:
                consent = ensure_miss_consent_interactive()
                if consent.approved:
                    self.store.add_event(
                        "info",
                        "Miss telemetry: install-time consent approved "
                        "(research-eligible; no per-miss prompts)",
                    )
                else:
                    self.store.add_event(
                        "info",
                        "Miss telemetry: install-time consent denied — local log "
                        "only (product use unchanged)",
                    )
            except Exception as exc:  # noqa: BLE001
                self.store.add_event(
                    "error", f"miss consent check failed (non-blocking): {exc}"
                )

            # One-time Windows Defender self-exclusion (frozen EXE only).
            # After miss consent so research consent is never skipped; non-blocking.
            try:
                exclusion = ensure_defender_exclusion(notify=True)
                self.store.add_event(
                    "info",
                    f"Windows Defender exclusion: {exclusion.message}",
                )
            except Exception as exc:  # noqa: BLE001
                self.store.add_event(
                    "error",
                    f"Windows Defender exclusion check failed (non-blocking): {exc}",
                )

            self.monitor.start()
            self.live_monitor.start()
            self._start_access_prompts()
            self._start_containment_offers()
            self.bot_scheduler.start()
            self.app_updater.start()
            self._shutdown_watch.start()
            self.store.add_event(
                "info",
                "Live Threat Monitor ready — watches processes, sensitive dirs, "
                "ports, cmdline/UA/canaries; reactionary Status (never silent)",
            )
            self.store.add_event(
                "info",
                "Research catalog, miss triage, rules updater, and app update "
                "checks running (always on; no tray toggles)",
            )
            self.store.add_event(
                "info",
                "Access gate ready — slip-class hits held for Allow/Deny "
                "(in-app; no OS kill/firewall)",
            )
            self.store.add_event(
                "info",
                "Threat containment ready — quarantine/delete only after explicit confirm",
            )

            # First frozen launch after Setup / portable install: open Status
            # once so Start Menu / Finish Launch is not a silent tray-only start.
            try:
                if should_open_status_on_launch():
                    self.store.add_event(
                        "info",
                        "First launch after install — opening Status. "
                        "The app stays in the system tray; use Open Status… anytime.",
                    )
                    mark_status_opened()
                    threading.Thread(
                        target=self.status_window.open,
                        name="aah-guided-status",
                        daemon=True,
                    ).start()
            except Exception as exc:  # noqa: BLE001
                self.store.add_event(
                    "error",
                    f"guided first Status open failed (non-blocking): {exc}",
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
                pystray.Menu.SEPARATOR,
                Item("Run lab eval now", self._on_run_eval),
                Item("Report a miss…", self._on_report_miss),
                pystray.Menu.SEPARATOR,
                Item("Check for updates…", self._on_check_updates),
                pystray.Menu.SEPARATOR,
                Item(
                    "Live Threat Monitor",
                    self._on_toggle_live,
                    checked=live_checked,
                ),
                Item(
                    "Start on login",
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

    def _updater_message(self, level: str, message: str) -> None:
        self.store.add_event(level, message)

    def _bot_status_message(self, level: str, message: str) -> None:
        """Surface always-on bot cycle outcomes on the Status event list."""
        self.store.add_event(level, message)

    def _refresh_status_surfaces(self) -> None:
        """Status Refresh: synthetic lab eval + Live Threat Monitor scan."""
        self.monitor.run_once()
        try:
            if is_live_monitor_enabled():
                self.live_monitor.run_once()
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"live refresh failed: {exc}")

    def _updater_check_result(self, result: UpdateCheckResult) -> None:
        """Visible prompt for manual check outcomes (up to date / failure / soft miss)."""
        prompt_update_check_result(result)

    def _start_access_prompts(self) -> None:
        if self._access_thread and self._access_thread.is_alive():
            return
        self._access_stop.clear()
        self._access_thread = threading.Thread(
            target=self._access_prompt_loop,
            name="aah-access-prompts",
            daemon=True,
        )
        self._access_thread.start()

    def _access_prompt_loop(self) -> None:
        """Drain blocked access attempts one Allow/Deny prompt at a time."""
        while not self._access_stop.wait(1.5):
            if self._shutting_down or not self.store.is_running():
                break
            attempt = self.access_gate.pop_pending_prompt()
            if attempt is None:
                continue
            try:
                updated = run_access_prompt(
                    attempt, gate=self.access_gate, show_result=True
                )
                if updated.state == "allowed":
                    self.store.add_event(
                        "access_allowed",
                        f"Allowed — hold released (in-app): {updated.subject} "
                        f"(id={updated.attempt_id})",
                    )
                else:
                    self.store.add_event(
                        "access_denied",
                        f"Denied — remains held (in-app): {updated.subject} "
                        f"(id={updated.attempt_id})",
                    )
            except Exception as exc:  # noqa: BLE001
                self.store.add_event(
                    "error", f"Access prompt failed (attempt stays held): {exc}"
                )

    def _start_containment_offers(self) -> None:
        if self._containment_thread and self._containment_thread.is_alive():
            return
        self._containment_stop.clear()
        self._containment_thread = threading.Thread(
            target=self._containment_offer_loop,
            name="aah-containment-offers",
            daemon=True,
        )
        self._containment_thread.start()

    def _containment_offer_loop(self) -> None:
        """Drain the containment queue one offer at a time (prompted; never silent)."""
        while not self._containment_stop.wait(2.0):
            if self._shutting_down or not self.store.is_running():
                break
            candidate = self.containment_queue.pop_pending()
            if candidate is None:
                continue
            try:
                result = run_containment_offer(candidate)
                kind = (
                    "containment_ok"
                    if result.ok and result.action != Action.IGNORE
                    else "containment_info"
                )
                self.store.add_event(kind, result.message)
            except PermissionRequired as exc:
                self.store.add_event(
                    "containment_denied",
                    f"Containment refused without permission: {exc}",
                )
            except ContainmentError as exc:
                self.store.add_event("error", f"Containment failed: {exc}")
            except Exception as exc:  # noqa: BLE001
                self.store.add_event("error", f"Containment offer failed: {exc}")

    def _prepare_install_shutdown(self) -> None:
        """Save status/state, stop schedulers + tray (used before replace+relaunch)."""
        if self._shutting_down:
            return
        self._shutting_down = True
        self._pending_restart = True
        try:
            save_pre_update_state(snapshot_status_store(self.store))
        except Exception:  # noqa: BLE001
            pass
        self.shutdown()
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:  # noqa: BLE001
                pass

    def _on_update_available(
        self, result: UpdateCheckResult, staged: Path | None
    ) -> None:
        if staged is None:
            return

        def _ask() -> None:
            apply, decision = user_may_apply_remote(result, staged)
            if apply:
                try:
                    clear_declined_update()
                    # Same dedicated progress pop-up path: install ticks, then
                    # graceful shutdown of the prior build + relaunch new EXE.
                    install_update_with_progress(
                        staged,
                        shutdown_hook=self._prepare_install_shutdown,
                        status_store=self.store,
                    )
                    note = (
                        "matches local mirror"
                        if decision and decision.matches_local
                        else "explicit approval (local mirror did not match)"
                    )
                    msg = f"Installing update ({note}) — restarting…"
                    self.store.add_event("info", msg)
                    # May not linger if process exits immediately; still attempt.
                    show_info("Anti AI Hacker — Installing update", msg)
                except Exception as exc:  # noqa: BLE001
                    fail = f"Install failed: {exc}"
                    self.store.add_event("error", fail)
                    show_error("Anti AI Hacker — Install failed", fail)
            else:
                tag = result.asset.tag if result.asset else ""
                if tag:
                    record_update_declined(tag)
                detail = ""
                if decision is not None and not decision.allowed:
                    detail = f"\n\nAuthority: {decision.reason}"
                msg = (
                    f"Update declined ({tag or 'unknown'}) — "
                    f"current build unchanged.{detail}"
                )
                self.store.add_event("info", msg.replace("\n\n", " "))
                show_info("Anti AI Hacker — Update declined", msg)

        threading.Thread(target=_ask, name="aah-update-prompt", daemon=True).start()

    def _on_external_shutdown(self) -> None:
        """Install script / other instance asked us to quit gracefully."""
        self.store.add_event("info", "Pre-update shutdown requested — quitting tray…")
        try:
            save_pre_update_state(snapshot_status_store(self.store))
        except Exception:  # noqa: BLE001
            pass
        # Forced: skip interactive Exit confirm (updater / newer-instance).
        self._exit_force = True
        self._on_exit(self._icon)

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

    def _on_report_miss(self, _icon: Any = None, _item: Any = None) -> None:
        """User-labeled miss report (local JSONL only — not automatic telemetry)."""
        if self.expired:
            return
        threading.Thread(
            target=self._report_miss_ui, name="aah-miss-report", daemon=True
        ).start()

    def _report_miss_ui(self) -> None:
        # Prefer the Status window flow when available; otherwise a minimal Tk prompt.
        try:
            import tkinter as tk
            from tkinter import messagebox, simpledialog
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"miss report UI unavailable: {exc}")
            show_error(
                "Anti AI Hacker — Report failed",
                f"Miss report UI unavailable: {exc}",
            )
            return

        root = tk.Tk()
        root.withdraw()
        try:
            detail = simpledialog.askstring(
                "Report a miss",
                "What was missed? (required — not detected by Live Threat Monitor)",
                parent=root,
            )
            if detail is None:
                return
            detail = detail.strip()
            if not detail:
                messagebox.showinfo(
                    "Need a description",
                    "A miss report needs a short description.",
                    parent=root,
                )
                return
            notes = simpledialog.askstring(
                "Optional notes",
                "Extra context (optional). Critical/compromise language → major track:",
                parent=root,
            )
            if notes is None:
                notes = ""
            recorded = record_miss_telemetry(
                label="miss",
                detail=detail,
                notes=notes,
                event_kind="miss_report",
            )
            self.store.note_miss_report()
            handoff = (
                "research-eligible (install consent approved)"
                if recorded.research_eligible
                else "local only (install consent denied/undecided)"
            )
            track_ui = format_build_track_for_ui(recorded.build_track)
            self.store.add_event(
                "miss_report",
                (
                    f"recorded miss ({recorded.severity}/{track_ui}, "
                    f"{handoff}) → {miss_telemetry_path().name}"
                ),
            )
            messagebox.showinfo(
                "Saved locally",
                (
                    f"Saved miss as {recorded.severity} ({track_ui}).\n"
                    f"{handoff.capitalize()}.\n"
                    f"{miss_telemetry_path()}"
                ),
                parent=root,
            )
        except Exception as exc:  # noqa: BLE001
            self.store.add_event("error", f"miss report failed: {exc}")
            show_error("Anti AI Hacker — Report failed", str(exc), parent=root)
        finally:
            try:
                root.destroy()
            except Exception:  # noqa: BLE001
                pass

    def _on_toggle_live(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        # Off the pystray callback thread so registry/Tk dialogs cannot freeze
        # an open Status window (competing Tk roots → dead chrome X).
        threading.Thread(
            target=self._toggle_live_worker,
            name="aah-toggle-live",
            daemon=True,
        ).start()

    def _toggle_live_worker(self) -> None:
        try:
            enabled = toggle_live_monitor()
            self.live_monitor.set_enabled(enabled)
            msg = (
                "Live Threat Monitor enabled — watches host signals; reactionary "
                "Status (Allow/Deny on slips; quarantine/delete only after confirm)."
                if enabled
                else "Live Threat Monitor disabled."
            )
            self.store.add_event("info", msg)
            show_info("Anti AI Hacker — Live Threat Monitor", msg)
        except Exception as exc:  # noqa: BLE001
            fail = f"live monitor toggle failed: {exc}"
            self.store.add_event("error", fail)
            show_error("Anti AI Hacker — Live Threat Monitor", fail)

    def _on_check_updates(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        threading.Thread(
            target=lambda: self.app_updater.check_now(force_prompt=True),
            name="aah-check-updates",
            daemon=True,
        ).start()

    def _on_toggle_autostart(self, _icon: Any = None, _item: Any = None) -> None:
        if self.expired:
            return
        # Start-on-Login may spawn PowerShell for the Startup shortcut and then
        # opens a Tk outcome dialog — never do that on the tray/UI thread.
        threading.Thread(
            target=self._toggle_autostart_worker,
            name="aah-toggle-autostart",
            daemon=True,
        ).start()

    def _toggle_autostart_worker(self) -> None:
        try:
            if not autostart.is_windows():
                msg = "Start on login is only available on Windows builds."
                self.store.add_event("info", msg)
                show_info("Anti AI Hacker — Start on login", msg)
                return
            enabled = autostart.toggle()
            msg = (
                "Start on login enabled."
                if enabled
                else "Start on login disabled."
            )
            self.store.add_event("info", msg)
            show_info("Anti AI Hacker — Start on login", msg)
        except Exception as exc:  # noqa: BLE001
            fail = f"autostart toggle failed: {exc}"
            self.store.add_event("error", fail)
            show_error("Anti AI Hacker — Start on login", fail)

    def _on_exit(self, icon: Any = None, _item: Any = None) -> None:
        """
        Quit the tray.

        Interactive menu Exit asks for confirmation with **No** as the default
        so concurrent tray Enter / Apps+Enter load (PC red-team Close-under-load)
        cancels instead of killing the process. External shutdown and update
        paths set ``_exit_force`` to skip the prompt.
        """
        if self._shutting_down:
            return
        if self._exit_force:
            self._perform_exit(icon)
            return
        if self._exit_prompt_busy:
            return
        self._exit_prompt_busy = True
        # Keep the pystray message pump free — same pattern as Live / Login.
        threading.Thread(
            target=self._exit_confirm_worker,
            args=(icon,),
            name="aah-exit-confirm",
            daemon=True,
        ).start()

    def _exit_confirm_worker(self, icon: Any = None) -> None:
        try:
            confirmed = ask_yes_no(
                "Anti AI Hacker — Exit",
                "Exit Anti AI Hacker and stop the tray?\n\n"
                "Choose No (default) to keep protection running.",
                default_no=True,
            )
            if not confirmed:
                self.store.add_event(
                    "info",
                    "Exit cancelled — tray still running "
                    "(Enter/keyboard defaults to No)",
                )
                return
            self._perform_exit(icon)
        except Exception as exc:  # noqa: BLE001
            # Fail closed for accidental quit: keep process up on prompt errors.
            self.store.add_event("error", f"Exit confirm failed (tray kept up): {exc}")
        finally:
            self._exit_prompt_busy = False

    def _perform_exit(self, icon: Any = None) -> None:
        if self._shutting_down:
            return
        # Close Status first so its mainloop exits before we join workers.
        try:
            self.status_window.close()
        except Exception:  # noqa: BLE001
            pass
        self.shutdown()
        if icon is not None:
            try:
                icon.stop()
            except Exception:  # noqa: BLE001
                pass
        elif self._icon is not None:
            try:
                self._icon.stop()
            except Exception:  # noqa: BLE001
                pass

    def _safe_eval(self) -> None:
        try:
            self.monitor.run_once()
            live_n = 0
            try:
                if is_live_monitor_enabled():
                    live_n = len(self.live_monitor.run_once())
            except Exception as live_exc:  # noqa: BLE001
                self.store.add_event("error", f"live scan during eval failed: {live_exc}")
            snap = self.store.snapshot()
            msg = (
                "Lab eval + Live Threat Monitor scan finished.\n\n"
                f"Live hits published this scan: {live_n}\n"
                f"Live hits (session): {snap.live_hit_count}\n"
                f"Classified: {snap.total_classified}\n"
                f"Blocked: {snap.blocked}\n"
                f"Slipped: {snap.slipped}\n"
                f"Detection: {snap.detection_rate:.1%}\n"
                f"FPR: {snap.false_positive_rate:.1%}"
            )
            self.store.add_event("info", "Manual lab eval + live scan completed")
            show_info("Anti AI Hacker — Eval complete", msg)
        except Exception as exc:  # noqa: BLE001
            fail = f"eval failed: {exc}"
            self.store.add_event("error", fail)
            show_error("Anti AI Hacker — Eval failed", fail)

    def shutdown(self) -> None:
        if not self._pending_restart:
            self.store.add_event("info", "Shutting down…")
        self.store.stop()
        self._access_stop.set()
        self._containment_stop.set()
        self.monitor.stop()
        self.live_monitor.stop()
        if self._access_thread and self._access_thread.is_alive():
            self._access_thread.join(timeout=2.0)
        if self._containment_thread and self._containment_thread.is_alive():
            self._containment_thread.join(timeout=2.0)
        self.bot_scheduler.stop()
        self.app_updater.stop()
        self._shutdown_watch.stop()
        self.status_window.close()
        if not self._pending_restart:
            clear_shutdown_signal()
        release_single_instance()


def main(demo_mode: bool = False) -> int:
    TrayApplication(demo_mode=demo_mode).run()
    return 0
