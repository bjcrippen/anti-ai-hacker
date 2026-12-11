"""Small Tk status window opened from the tray."""

from __future__ import annotations

import threading
import time
import tkinter as tk
import webbrowser
from tkinter import messagebox, simpledialog, ttk
from typing import Callable

from anti_ai_hacker.bots.paths import miss_telemetry_path
from anti_ai_hacker.ui.access_prompt import default_access_gate
from anti_ai_hacker.ui.build_version import display_version
from anti_ai_hacker.ui.containment_candidates import default_containment_queue
from anti_ai_hacker.ui.daily_posts import latest_daily_post
from anti_ai_hacker.ui.display_placement import status_window_geometry
from anti_ai_hacker.ui.miss_consent import load_miss_consent
from anti_ai_hacker.ui.miss_telemetry import (
    category_from_kind,
    format_build_track_for_ui,
    record_miss_telemetry,
)
from anti_ai_hacker.ui.status_store import StatusEvent, StatusStore
from anti_ai_hacker.ui.status_view import (
    DEFAULT_DETAIL_MODE,
    DEFAULT_MISSES_SLIPS_EXPANDED,
    StatusDetailMode,
    detail_toggle_label,
    format_status_summary,
    is_compact_mode,
    list_scroll_policy,
    misses_slips_chevron_label,
    scroll_moveto_fraction,
    toggle_detail_mode,
    toggle_misses_slips_expanded,
)
from anti_ai_hacker.ui.support_dialog import open_support_dialog
from anti_ai_hacker.ui.theme import (
    FONTS,
    SPACING,
    apply_window_theme,
    style_banner,
    style_listbox,
)
from anti_ai_hacker.ui.trial import EXPIRED_MESSAGE, TrialStatus
from anti_ai_hacker.ui.window_close import (
    bind_close_protocol,
    release_grabs,
    safe_destroy,
    schedule_safe_destroy,
)


class StatusWindow:
    """Live status: detection counts, blocked IPs, recent events."""

    def __init__(
        self,
        store: StatusStore,
        on_refresh_request: Callable[[], None] | None = None,
        demo_mode: bool = False,
        trial: TrialStatus | None = None,
    ) -> None:
        self.store = store
        self.on_refresh_request = on_refresh_request
        self.demo_mode = demo_mode
        self.trial = trial
        self.root: tk.Tk | None = None
        self._poll_ms = 1000
        self._closing = False
        self._refresh_busy = False
        self._ui_lock = threading.Lock()
        self._displayed_events: list[StatusEvent] = []
        self._selected_event_id: str | None = None
        # Session-level preference (StatusWindow is long-lived on the tray).
        self._detail_mode: StatusDetailMode = DEFAULT_DETAIL_MODE
        self._misses_slips_expanded = DEFAULT_MISSES_SLIPS_EXPANDED
        self._body: ttk.Frame | None = None
        self._header: ttk.Frame | None = None
        self._demo_banner: tk.Widget | None = None
        self._about: tk.Widget | None = None
        self._about_text: str = ""
        self._about_url: str = ""
        self._trial_banner: tk.Widget | None = None
        self._mid: ttk.Panedwindow | None = None
        self._report: ttk.Frame | None = None
        self._report_body: ttk.Frame | None = None
        self._misses_toggle: ttk.Label | None = None
        self._action_bar: ttk.Frame | None = None
        self._detail_toggle: ttk.Button | None = None
        self._expanded_geometry = "620x560"
        # Compact keeps summary + pinned report chevron + action buttons.
        self._compact_geometry = "620x280"

    def open(self) -> None:
        # Tray default-click + menu each spawn a daemon thread. Without a lock,
        # two threads can both pass ``root is None`` and call ``tk.Tk()`` —
        # observed as tcl86t.dll exception 0x80000003 on Windows demo EXEs.
        if not self._ui_lock.acquire(blocking=False):
            self._lift_if_open()
            return

        try:
            if self.root is not None:
                try:
                    self.root.lift()
                    self.root.focus_force()
                    return
                except tk.TclError:
                    self.root = None

            if self.trial and self.trial.expired:
                self._open_expired_only()
                return

            self._open_main_status()
        finally:
            self._ui_lock.release()

    def _lift_if_open(self) -> None:
        root = self.root
        if root is None:
            return
        try:
            # Marshal onto the Status UI thread — cross-thread lift is unsafe.
            root.after(0, lambda: self._safe_lift(root))
        except tk.TclError:
            pass

    @staticmethod
    def _safe_lift(root: tk.Tk) -> None:
        try:
            root.lift()
            root.focus_force()
        except tk.TclError:
            pass

    def _open_main_status(self) -> None:
        if self._closing:
            return
        root = tk.Tk()
        title = "Anti AI Hacker — Status"
        if self.demo_mode:
            title = "Anti AI Hacker — DEMO MODE"
        root.title(title)
        # Prefer second monitor (index 1); single-display setups stay on primary.
        root.geometry(status_window_geometry(self._expanded_geometry))
        root.minsize(460, 200)
        self.root = root
        apply_window_theme(root)

        pad = SPACING["window"]
        section = SPACING["section"]
        tight = SPACING["tight"]
        btn_gap = SPACING["button_gap"]
        pane_pad = SPACING["tight"] + 2  # 6 — preview list chrome

        frame = ttk.Frame(root, padding=pad)
        frame.pack(fill=tk.BOTH, expand=True)

        # Pin report-misses + action buttons at the bottom (pack bottom-first).
        # Body fills remaining space above the hairline separator.
        pinned = ttk.Frame(frame, style="ActionBar.TFrame")
        pinned.pack(side=tk.BOTTOM, fill=tk.X)
        self._action_bar = pinned

        # Action row sits at the very bottom of the pinned stack.
        buttons = ttk.Frame(pinned, style="ActionBar.TFrame")
        buttons.pack(side=tk.BOTTOM, fill=tk.X)
        ttk.Button(
            buttons,
            text="Refresh now",
            style="Accent.TButton",
            command=self._refresh_clicked,
        ).pack(side=tk.LEFT)
        ttk.Button(buttons, text="Get Help", command=self._open_help).pack(
            side=tk.LEFT, padx=(btn_gap, 0)
        )
        self._detail_toggle = ttk.Button(
            buttons,
            text=detail_toggle_label(self._detail_mode),
            command=self._toggle_detail_mode,
        )
        self._detail_toggle.pack(side=tk.LEFT, padx=(btn_gap, 0))

        consent = load_miss_consent()
        if consent.approved:
            consent_line = (
                "Miss reports: install consent approved — research-eligible "
                "(one-time; no per-miss prompt)."
            )
        elif consent.decided:
            consent_line = (
                "Miss reports: install consent denied — local log only "
                "(product use unchanged; research/build pipeline off)."
            )
        else:
            consent_line = (
                "Miss reports: install consent undecided — local log only "
                "until first-run/install choice."
            )

        # Report miss / FP / FN — pinned with the action bar (above buttons).
        report = ttk.Labelframe(pinned, text="", padding=pane_pad)
        report.pack(side=tk.BOTTOM, fill=tk.X, pady=(0, section))
        self._report = report

        misses_toggle = ttk.Label(
            report,
            text=misses_slips_chevron_label(self._misses_slips_expanded),
            style="SectionToggle.TLabel",
            cursor="hand2",
        )
        misses_toggle.pack(anchor=tk.W)
        misses_toggle.bind("<Button-1>", self._on_misses_slips_toggle)
        self._misses_toggle = misses_toggle

        report_body = ttk.Frame(report)
        self._report_body = report_body
        ttk.Label(
            report_body,
            text=(
                f"{consent_line}\n"
                "Reactionary Status: label a live_* event as FP/FN, or use "
                "Report miss… for something not detected."
            ),
            wraplength=580,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(0, tight))
        report_btns = ttk.Frame(report_body)
        report_btns.pack(fill=tk.X)
        ttk.Button(
            report_btns,
            text="Mark false positive",
            command=lambda: self._label_selected("false_positive"),
        ).pack(side=tk.LEFT, padx=(0, btn_gap))
        ttk.Button(
            report_btns,
            text="Mark false negative",
            command=lambda: self._label_selected("false_negative"),
        ).pack(side=tk.LEFT, padx=(0, btn_gap))
        ttk.Button(
            report_btns,
            text="Report miss…",
            command=self._report_miss_dialog,
        ).pack(side=tk.LEFT)
        self._apply_misses_slips_expanded()

        # Hairline above the pinned stack — section gap matches preview rhythm.
        ttk.Separator(frame, orient=tk.HORIZONTAL).pack(
            side=tk.BOTTOM, fill=tk.X, pady=(section, section)
        )

        body = ttk.Frame(frame)
        body.pack(fill=tk.BOTH, expand=True)
        self._body = body

        banner_padx = SPACING["banner_padx"]
        banner_pady = SPACING["banner_pady"]

        # Version badge — top-right (demo: vX.Y.Z-demo-windows; packaging: vX.Y.Z).
        # DEMO MODE banner (when present) packs above this header (AAHP-130).
        header = ttk.Frame(body)
        header.pack(fill=tk.X, pady=(0, section))
        self._header = header
        ttk.Label(header, text="Anti AI Hacker", style="Brand.TLabel").pack(
            side=tk.LEFT, anchor=tk.NW
        )
        ttk.Label(
            header,
            text=display_version(demo_mode=self.demo_mode),
            style="Muted.TLabel",
            justify=tk.RIGHT,
        ).pack(side=tk.RIGHT, anchor=tk.NE)

        if self.demo_mode:
            demo_banner = tk.Label(
                body,
                text=(
                    "DEMO MODE — Live Threat Monitor watches host signals "
                    "(reactionary Status) · synthetic eval for lab scores"
                ),
                padx=banner_padx,
                pady=banner_pady,
                wraplength=580,
                justify=tk.LEFT,
            )
            style_banner(demo_banner, kind="demo")
            # Top of Status body — above brand/version header.
            demo_banner.pack(fill=tk.X, pady=(0, section), before=header)
            self._demo_banner = demo_banner

        # Navy about strip: latest daily post only (live-updates on _tick).
        post = latest_daily_post()
        self._about_text = post.text
        self._about_url = post.url
        about = tk.Label(
            body,
            text=post.text,
            padx=banner_padx,
            pady=banner_pady,
            wraplength=580,
            justify=tk.LEFT,
            cursor="hand2",
        )
        style_banner(about, kind="info")
        # Link affordance on navy banner (underline + teal; whole strip opens URL).
        about.configure(
            font=(*FONTS["banner"][:2], "underline"),
            fg="#5eead4",
            cursor="hand2",
        )
        about.bind("<Button-1>", self._on_about_click)
        about.pack(fill=tk.X, pady=(0, section))
        self._about = about

        if self.trial and self.trial.active:
            trial_banner = tk.Label(
                body,
                text=f"Trial: {self.trial.days_remaining} day(s) remaining",
                padx=banner_padx,
                pady=banner_pady,
            )
            style_banner(trial_banner, kind="trial")
            trial_banner.pack(fill=tk.X, pady=(0, section))
            self._trial_banner = trial_banner

        self.summary = ttk.Label(
            body, text="Loading…", style="Summary.TLabel", justify=tk.LEFT
        )
        self.summary.pack(anchor=tk.W, pady=(0, section))

        mid = ttk.Panedwindow(body, orient=tk.HORIZONTAL)
        mid.pack(fill=tk.BOTH, expand=True, pady=(0, 0))
        self._mid = mid

        left = ttk.Labelframe(
            mid, text="Blocked IPs (synthetic eval)", padding=pane_pad
        )
        right = ttk.Labelframe(
            mid, text="Recent events (live + eval)", padding=pane_pad
        )
        mid.add(left, weight=1)
        mid.add(right, weight=2)

        self.ip_list = tk.Listbox(left, height=12)
        style_listbox(self.ip_list)
        self.ip_list.pack(fill=tk.BOTH, expand=True)

        events_wrap = ttk.Frame(right)
        events_wrap.pack(fill=tk.BOTH, expand=True)
        self.event_list = tk.Listbox(events_wrap, height=12)
        style_listbox(self.event_list)
        event_scroll = ttk.Scrollbar(
            events_wrap, orient=tk.VERTICAL, command=self.event_list.yview
        )
        self.event_list.configure(yscrollcommand=event_scroll.set)
        event_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.event_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.event_list.bind("<<ListboxSelect>>", self._on_event_select)

        # No Close button on Status — use the window manager chrome to dismiss.
        bind_close_protocol(root, self.close)
        self._apply_detail_mode(initial=True)
        # Abort if Close raced in during widget build (block-first close wins).
        if self._closing:
            self.root = None
            safe_destroy(root, quit_mainloop=True)
            return
        self._closing = False
        self._tick()
        root.mainloop()
        self.root = None
        self._closing = False
        self._body = None
        self._header = None
        self._demo_banner = None
        self._about = None
        self._trial_banner = None
        self._mid = None
        self._report = None
        self._report_body = None
        self._misses_toggle = None
        self._action_bar = None
        self._detail_toggle = None

    def _toggle_detail_mode(self) -> None:
        self._detail_mode = toggle_detail_mode(self._detail_mode)
        self._apply_detail_mode()
        self._render()

    def _on_misses_slips_toggle(self, _event: object = None) -> None:
        self._misses_slips_expanded = toggle_misses_slips_expanded(
            self._misses_slips_expanded
        )
        self._apply_misses_slips_expanded()

    def _apply_misses_slips_expanded(self) -> None:
        """Show or hide Misses and slips body; update triangle chevron label."""
        if self._misses_toggle is not None:
            try:
                self._misses_toggle.configure(
                    text=misses_slips_chevron_label(self._misses_slips_expanded)
                )
            except tk.TclError:
                pass
        body = self._report_body
        if body is None:
            return
        try:
            if self._misses_slips_expanded:
                if body.winfo_manager() == "":
                    body.pack(fill=tk.X, pady=(SPACING["tight"], 0))
            else:
                body.pack_forget()
        except tk.TclError:
            pass

    def _apply_detail_mode(self, *, initial: bool = False) -> None:
        """Show or hide verbose panes; update toggle label and window size."""
        compact = is_compact_mode(self._detail_mode)
        if self._detail_toggle is not None:
            self._detail_toggle.configure(text=detail_toggle_label(self._detail_mode))

        if compact:
            # Report-misses stays in the pinned bottom stack (like action buttons).
            for widget in (
                self._demo_banner,
                self._about,
                self._trial_banner,
                self._mid,
            ):
                if widget is None:
                    continue
                try:
                    widget.pack_forget()
                except tk.TclError:
                    pass
        else:
            self._repack_detailed_panes()

        if self.root is not None and (not initial or compact):
            try:
                self.root.geometry(
                    self._compact_geometry if compact else self._expanded_geometry
                )
            except tk.TclError:
                pass

    def _repack_detailed_panes(self) -> None:
        """Restore banners / mid inside the expandable body (above pinned stack)."""
        if self.root is None or self._body is None:
            return
        section = SPACING["section"]
        # DEMO MODE strip stays at the very top of the body (above header).
        if (
            self._demo_banner is not None
            and self._demo_banner.winfo_manager() == ""
            and self._header is not None
        ):
            self._demo_banner.pack(
                fill=tk.X, pady=(0, section), before=self._header
            )
        # Navy about under header (preview hierarchy).
        if self._about is not None and self._about.winfo_manager() == "":
            self._about.pack(fill=tk.X, pady=(0, section), before=self.summary)
        if (
            self._trial_banner is not None
            and self._trial_banner.winfo_manager() == ""
        ):
            self._trial_banner.pack(
                fill=tk.X, pady=(0, section), before=self.summary
            )
        if self._mid is not None and self._mid.winfo_manager() == "":
            self._mid.pack(fill=tk.BOTH, expand=True, after=self.summary)

    def _open_help(self) -> None:
        if self.root is None:
            return
        open_support_dialog(self.root, demo_mode=self.demo_mode)

    def _open_expired_only(self) -> None:
        """Expired trial: show only the expiry message — no monitoring UI."""
        if self._closing:
            return
        root = tk.Tk()
        root.title("Anti AI Hacker — Trial Expired")
        root.geometry(status_window_geometry("420x200"))
        root.minsize(360, 160)
        self.root = root
        apply_window_theme(root)

        pad = SPACING["window"]
        section = SPACING["section"]
        frame = ttk.Frame(root, padding=pad)
        frame.pack(fill=tk.BOTH, expand=True)

        # Version still visible on expired window for support.
        ttk.Label(
            frame,
            text=display_version(demo_mode=self.demo_mode),
            style="Muted.TLabel",
        ).pack(anchor=tk.NE)

        expired = tk.Label(
            frame,
            text=EXPIRED_MESSAGE,
            wraplength=360,
            justify=tk.CENTER,
        )
        style_banner(expired, kind="danger")
        expired.pack(expand=True, pady=section)

        ttk.Label(
            frame,
            text="The tray icon remains visible but non-functional. Use Exit on the tray menu.",
            wraplength=360,
            justify=tk.CENTER,
            style="Muted.TLabel",
        ).pack(pady=(0, section))

        buttons = ttk.Frame(frame)
        buttons.pack(fill=tk.X)
        ttk.Button(buttons, text="Get Help", command=self._open_help).pack(
            side=tk.LEFT
        )
        ttk.Button(
            buttons, text="Close", style="Accent.TButton", command=self.close
        ).pack(side=tk.RIGHT)
        bind_close_protocol(root, self.close)
        if self._closing:
            self.root = None
            safe_destroy(root, quit_mainloop=True)
            return
        self._closing = False
        root.mainloop()
        self.root = None
        self._closing = False

    def close(self) -> None:
        """Always respond to chrome X / Close — never block on heavy work."""
        # Non-blocking only: open() holds ``_ui_lock`` for the whole mainloop,
        # so a blocking acquire here would deadlock the Close button. Mark
        # closing first so mid-open builders abort before mainloop (#70 race).
        self._closing = True
        acquired = self._ui_lock.acquire(blocking=False)
        try:
            root = self.root
            if root is None:
                # Idempotent close with no live window — clear the flag so a
                # later Open Status is not permanently blocked.
                self._closing = False
                return
            # Clear before destroy so _tick / refresh cannot resurrect work.
            self.root = None
        finally:
            if acquired:
                self._ui_lock.release()

        def _finish() -> None:
            release_grabs(root)
            safe_destroy(root, quit_mainloop=True)

        # Marshal onto the Status UI thread when Close comes from tray Exit /
        # shutdown (cross-thread destroy is a common Windows hang).
        try:
            root.after(0, _finish)
        except tk.TclError:
            _finish()
        except Exception:  # noqa: BLE001
            schedule_safe_destroy(root, quit_mainloop=True)

    def _refresh_clicked(self) -> None:
        if self.trial and self.trial.expired:
            messagebox.showinfo(
                "Trial expired",
                "Trial has expired — refresh is unavailable.",
                parent=self.root,
            )
            return
        if self._refresh_busy or self._closing or self.root is None:
            return
        self._refresh_busy = True
        # Keep WM_DELETE responsive: never run eval/IO on the Tk thread.

        def _work() -> None:
            err: Exception | None = None
            try:
                if self.on_refresh_request:
                    self.on_refresh_request()
            except Exception as exc:  # noqa: BLE001
                err = exc
            root = self.root
            if root is None or self._closing:
                self._refresh_busy = False
                return

            def _finish() -> None:
                self._refresh_busy = False
                if self.root is None or self._closing:
                    return
                if err is not None:
                    messagebox.showerror(
                        "Refresh failed",
                        str(err),
                        parent=self.root,
                    )
                    return
                try:
                    self._render()
                    snap = self.store.snapshot()
                    messagebox.showinfo(
                        "Refreshed",
                        (
                            "Status refreshed (lab eval + Live Threat Monitor "
                            "scan when available).\n\n"
                            f"Live hits: {snap.live_hit_count}\n"
                            f"Miss reports: {snap.miss_report_count}\n"
                            f"Classified: {snap.total_classified} · "
                            f"Blocked: {snap.blocked} · Slipped: {snap.slipped}"
                        ),
                        parent=self.root,
                    )
                except Exception as exc:  # noqa: BLE001
                    messagebox.showerror(
                        "Refresh failed",
                        str(exc),
                        parent=self.root,
                    )

            try:
                root.after(0, _finish)
            except tk.TclError:
                self._refresh_busy = False

        threading.Thread(
            target=_work, name="aah-status-refresh", daemon=True
        ).start()

    def _tick(self) -> None:
        if self.root is None or self._closing:
            return
        try:
            self._render()
            self.root.after(self._poll_ms, self._tick)
        except tk.TclError:
            self.root = None

    def _on_event_select(self, _event: object = None) -> None:
        if not self.event_list.curselection():
            return
        index = int(self.event_list.curselection()[0])
        if 0 <= index < len(self._displayed_events):
            self._selected_event_id = self._displayed_events[index].event_id or None

    def _selected_event(self) -> StatusEvent | None:
        if not self.event_list.curselection():
            # Fall back to last remembered id if list re-rendered.
            if self._selected_event_id:
                return self.store.find_event(self._selected_event_id)
            return None
        index = int(self.event_list.curselection()[0])
        if 0 <= index < len(self._displayed_events):
            return self._displayed_events[index]
        return None

    def _label_selected(self, label: str) -> None:
        event = self._selected_event()
        if event is None or not event.kind.startswith("live_"):
            messagebox.showinfo(
                "Select a live event",
                "Select a live_* event in Recent events, then mark FP or FN.\n"
                "For something never detected, use Report miss…",
                parent=self.root,
            )
            return
        notes = simpledialog.askstring(
            "Optional notes",
            f"Notes for {label.replace('_', ' ')} (optional):",
            parent=self.root,
        )
        if notes is None:
            return
        try:
            recorded = record_miss_telemetry(
                label=label,  # type: ignore[arg-type]
                detail=event.detail,
                source=event.client_ip,
                notes=notes,
                event_id=event.event_id,
                event_kind=event.kind,
                event_ts=event.timestamp,
                category=category_from_kind(event.kind),
            )
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Report failed", str(exc), parent=self.root)
            return
        self.store.note_miss_report()
        handoff = (
            "research-eligible"
            if recorded.research_eligible
            else "local only (consent denied/undecided)"
        )
        track_ui = format_build_track_for_ui(recorded.build_track)
        self.store.add_event(
            "miss_report",
            (
                f"recorded {recorded.label} ({recorded.severity}/"
                f"{track_ui}, {handoff}) → {miss_telemetry_path().name}"
            ),
        )
        messagebox.showinfo(
            "Saved locally",
            (
                f"Saved {recorded.label} as {recorded.severity} "
                f"({track_ui}).\n"
                f"{handoff.capitalize()}.\n"
                f"{miss_telemetry_path()}"
            ),
            parent=self.root,
        )

    def _report_miss_dialog(self) -> None:
        detail = simpledialog.askstring(
            "Report miss",
            "What was missed? (required — ground truth the monitor did not alert on)",
            parent=self.root,
        )
        if detail is None:
            return
        detail = detail.strip()
        if not detail:
            messagebox.showinfo(
                "Need a description",
                "A miss report needs a short description of what was missed.",
                parent=self.root,
            )
            return
        notes = simpledialog.askstring(
            "Optional notes",
            "Extra context (optional). Mention critical/compromise for major track:",
            parent=self.root,
        )
        if notes is None:
            notes = ""
        try:
            recorded = record_miss_telemetry(
                label="miss",
                detail=detail,
                notes=notes,
                event_kind="miss_report",
                category="",
            )
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Report failed", str(exc), parent=self.root)
            return
        self.store.note_miss_report()
        handoff = (
            "research-eligible"
            if recorded.research_eligible
            else "local only (consent denied/undecided)"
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
            parent=self.root,
        )

    def _capture_event_scroll(self) -> tuple[float, float]:
        try:
            top, bottom = self.event_list.yview()
            return float(top), float(bottom)
        except (tk.TclError, TypeError, ValueError, AttributeError):
            return 0.0, 1.0

    def _restore_event_scroll(self, saved_top: float, saved_bottom: float) -> None:
        policy = list_scroll_policy(saved_top, saved_bottom)
        fraction = scroll_moveto_fraction(policy, saved_top)
        try:
            self.event_list.yview_moveto(fraction)
        except tk.TclError:
            pass

    def _on_about_click(self, _event: object = None) -> None:
        """Open the latest daily post URL (or Releases fallback) in the browser."""
        url = (self._about_url or "").strip()
        if not url:
            return
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001 — never break Status on browser failure
            pass

    def _refresh_about_from_daily_posts(self) -> None:
        """Keep the about strip on the single latest daily post (replace-in-place)."""
        about = self._about
        if about is None:
            return
        try:
            post = latest_daily_post()
        except Exception:  # noqa: BLE001 — keep prior about text on load errors
            return
        if post.text == self._about_text and post.url == self._about_url:
            return
        self._about_text = post.text
        self._about_url = post.url
        try:
            about.configure(text=post.text)
        except tk.TclError:
            pass

    def _render(self) -> None:
        snap = self.store.snapshot()
        try:
            pending = default_containment_queue().pending_count()
        except Exception:  # noqa: BLE001 — never block Status paint on queue
            pending = 0
        try:
            access_holds = default_access_gate().pending_count()
        except Exception:  # noqa: BLE001 — never block Status paint on gate
            access_holds = 0
        self._refresh_about_from_daily_posts()
        self.summary.configure(
            text=format_status_summary(
                snap,
                mode=self._detail_mode,
                demo_mode=self.demo_mode,
                trial=self.trial,
                containment_pending=pending,
                access_holds_pending=access_holds,
            )
        )

        if is_compact_mode(self._detail_mode):
            # Detail panes are hidden; skip list rebuilds until expanded again.
            return

        self.ip_list.delete(0, tk.END)
        for ip in snap.blocked_ips:
            self.ip_list.insert(tk.END, ip)
        if not snap.blocked_ips:
            self.ip_list.insert(tk.END, "(none yet)")

        saved_top, saved_bottom = self._capture_event_scroll()
        previous_id = self._selected_event_id
        self._displayed_events = list(snap.recent_events[:40])
        self.event_list.delete(0, tk.END)
        restore_index: int | None = None
        for idx, event in enumerate(self._displayed_events):
            stamp = time.strftime("%H:%M:%S", time.localtime(event.timestamp))
            ip = f" [{event.client_ip}]" if event.client_ip else ""
            self.event_list.insert(tk.END, f"{stamp} {event.kind}{ip}: {event.detail}")
            if previous_id and event.event_id == previous_id:
                restore_index = idx
        if not self._displayed_events:
            self.event_list.insert(tk.END, "(no events yet)")
        elif restore_index is not None:
            self.event_list.selection_set(restore_index)
            # Do not see()/scroll to selection — that jumps the viewport.
        self._restore_event_scroll(saved_top, saved_bottom)
