"""Small Tk status window opened from the tray."""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk
from typing import Callable

from anti_ai_hacker.ui.build_version import display_version
from anti_ai_hacker.ui.status_store import StatusStore
from anti_ai_hacker.ui.support_dialog import open_support_dialog
from anti_ai_hacker.ui.trial import EXPIRED_MESSAGE, TrialStatus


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

    def open(self) -> None:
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

        root = tk.Tk()
        title = "Anti AI Hacker — Status"
        if self.demo_mode:
            title = "Anti AI Hacker — DEMO MODE"
        root.title(title)
        root.geometry("560x520")
        root.minsize(420, 360)
        self.root = root

        frame = ttk.Frame(root, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)

        # Version badge — top-right (demo: vX.Y.Z-demo-windows; packaging: vX.Y.Z).
        header = ttk.Frame(frame)
        header.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(header, text="Anti AI Hacker", font=("Segoe UI", 11, "bold")).pack(
            side=tk.LEFT, anchor=tk.NW
        )
        ttk.Label(
            header,
            text=display_version(demo_mode=self.demo_mode),
            foreground="#64748b",
            font=("Segoe UI", 9),
            justify=tk.RIGHT,
        ).pack(side=tk.RIGHT, anchor=tk.NE)

        if self.demo_mode:
            banner = tk.Label(
                frame,
                text=(
                    "DEMO MODE — Live Threat Monitor watches host signals · "
                    "synthetic eval remains for lab scores"
                ),
                bg="#b45309",
                fg="#fff7ed",
                font=("Segoe UI", 10, "bold"),
                padx=8,
                pady=6,
                wraplength=520,
                justify=tk.LEFT,
            )
            banner.pack(fill=tk.X, pady=(0, 8))
        else:
            about = tk.Label(
                frame,
                text=(
                    "Live Threat Monitor (default ON) surfaces process / file / "
                    "network AI-tooling signals — detection only, no auto-remediation. "
                    "Synthetic eval is separate (lab scores)."
                ),
                bg="#0f172a",
                fg="#e2e8f0",
                font=("Segoe UI", 9),
                padx=8,
                pady=6,
                wraplength=520,
                justify=tk.LEFT,
            )
            about.pack(fill=tk.X, pady=(0, 8))

        if self.trial and self.trial.active:
            trial_banner = tk.Label(
                frame,
                text=f"Trial: {self.trial.days_remaining} day(s) remaining",
                bg="#0f766e",
                fg="#ecfdf5",
                font=("Segoe UI", 10, "bold"),
                padx=8,
                pady=4,
            )
            trial_banner.pack(fill=tk.X, pady=(0, 8))

        self.summary = ttk.Label(frame, text="Loading…", justify=tk.LEFT)
        self.summary.pack(anchor=tk.W, pady=(0, 8))

        mid = ttk.Panedwindow(frame, orient=tk.HORIZONTAL)
        mid.pack(fill=tk.BOTH, expand=True)

        left = ttk.Labelframe(mid, text="Blocked IPs (synthetic eval)", padding=6)
        right = ttk.Labelframe(mid, text="Recent events (live + eval)", padding=6)
        mid.add(left, weight=1)
        mid.add(right, weight=2)

        self.ip_list = tk.Listbox(left, height=12)
        self.ip_list.pack(fill=tk.BOTH, expand=True)
        self.event_list = tk.Listbox(right, height=12)
        self.event_list.pack(fill=tk.BOTH, expand=True)

        buttons = ttk.Frame(frame)
        buttons.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(buttons, text="Refresh now", command=self._refresh_clicked).pack(
            side=tk.LEFT
        )
        ttk.Button(buttons, text="Get Help", command=self._open_help).pack(
            side=tk.LEFT, padx=(8, 0)
        )
        ttk.Button(buttons, text="Close", command=self.close).pack(side=tk.RIGHT)

        root.protocol("WM_DELETE_WINDOW", self.close)
        self._tick()
        root.mainloop()
        self.root = None

    def _open_help(self) -> None:
        if self.root is None:
            return
        open_support_dialog(self.root, demo_mode=self.demo_mode)

    def _open_expired_only(self) -> None:
        """Expired trial: show only the expiry message — no monitoring UI."""
        root = tk.Tk()
        root.title("Anti AI Hacker — Trial Expired")
        root.geometry("420x200")
        root.minsize(360, 160)
        self.root = root

        frame = ttk.Frame(root, padding=16)
        frame.pack(fill=tk.BOTH, expand=True)

        # Version still visible on expired window for support.
        ttk.Label(
            frame,
            text=display_version(demo_mode=self.demo_mode),
            foreground="#64748b",
            font=("Segoe UI", 9),
        ).pack(anchor=tk.NE)

        tk.Label(
            frame,
            text=EXPIRED_MESSAGE,
            fg="#7f1d1d",
            font=("Segoe UI", 12, "bold"),
            wraplength=360,
            justify=tk.CENTER,
        ).pack(expand=True, pady=12)

        ttk.Label(
            frame,
            text="The tray icon remains visible but non-functional. Use Exit on the tray menu.",
            wraplength=360,
            justify=tk.CENTER,
        ).pack(pady=(0, 8))

        buttons = ttk.Frame(frame)
        buttons.pack(fill=tk.X)
        ttk.Button(buttons, text="Get Help", command=self._open_help).pack(
            side=tk.LEFT
        )
        ttk.Button(buttons, text="Close", command=self.close).pack(side=tk.RIGHT)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.mainloop()
        self.root = None

    def close(self) -> None:
        if self.root is not None:
            try:
                self.root.destroy()
            except tk.TclError:
                pass
            self.root = None

    def _refresh_clicked(self) -> None:
        if self.trial and self.trial.expired:
            return
        if self.on_refresh_request:
            self.on_refresh_request()
        self._render()

    def _tick(self) -> None:
        if self.root is None:
            return
        self._render()
        self.root.after(self._poll_ms, self._tick)

    def _render(self) -> None:
        snap = self.store.snapshot()
        last = (
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(snap.last_eval_at))
            if snap.last_eval_at
            else "never"
        )
        last_live = (
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(snap.last_live_scan_at))
            if snap.last_live_scan_at
            else "never"
        )
        pattern_lines = []
        for name, stats in sorted(snap.by_pattern.items()):
            if not stats.get("attack_like") and name == "benign":
                continue
            pattern_lines.append(
                f"  {name}: blocked={stats.get('blocked', 0)} "
                f"slipped={stats.get('slipped', 0)}"
            )
        patterns = "\n".join(pattern_lines) or "  (no pattern data yet)"
        live_cats = ", ".join(
            f"{k}={v}" for k, v in sorted(snap.live_hits_by_category.items())
        ) or "none"
        live_state = "ON" if snap.live_enabled else "OFF"
        mode_line = "Mode: DEMO (live host signals + synthetic lab eval)\n" if self.demo_mode else ""
        trial_line = ""
        if self.trial and self.trial.active:
            trial_line = f"Trial: {self.trial.days_remaining} day(s) remaining\n"
        self.summary.configure(
            text=(
                f"{mode_line}"
                f"{trial_line}"
                f"Live Threat Monitor: {live_state}   hits: {snap.live_hit_count} "
                f"({live_cats})   last scan: {last_live}\n"
                f"Last synthetic eval: {last}\n"
                f"Classified: {snap.total_classified}   "
                f"Blocked: {snap.blocked}   "
                f"Slipped: {snap.slipped}\n"
                f"Detection: {snap.detection_rate:.1%}   "
                f"FPR: {snap.false_positive_rate:.1%}\n"
                f"Per-pattern (synthetic):\n{patterns}"
            )
        )

        self.ip_list.delete(0, tk.END)
        for ip in snap.blocked_ips:
            self.ip_list.insert(tk.END, ip)
        if not snap.blocked_ips:
            self.ip_list.insert(tk.END, "(none yet)")

        self.event_list.delete(0, tk.END)
        for event in snap.recent_events[:40]:
            stamp = time.strftime("%H:%M:%S", time.localtime(event.timestamp))
            ip = f" [{event.client_ip}]" if event.client_ip else ""
            self.event_list.insert(tk.END, f"{stamp} {event.kind}{ip}: {event.detail}")
        if not snap.recent_events:
            self.event_list.insert(tk.END, "(no events yet)")
