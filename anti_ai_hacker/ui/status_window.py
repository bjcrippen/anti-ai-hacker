"""Small Tk status window opened from the tray."""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk
from typing import Callable

from anti_ai_hacker.ui.build_version import display_version
from anti_ai_hacker.ui.diagnose_window import DiagnoseWindow
from anti_ai_hacker.ui.disclaimers import DISCLAIMER_ITEMS, SYNTHETIC_STATUS_LINE
from anti_ai_hacker.ui.status_store import StatusStore
from anti_ai_hacker.ui.trial import EXPIRED_MESSAGE, TrialStatus


class StatusWindow:
    """Live status: detection counts, blocked IPs, recent events."""

    def __init__(
        self,
        store: StatusStore,
        on_refresh_request: Callable[[], None] | None = None,
        on_exit_request: Callable[[], None] | None = None,
        demo_mode: bool = False,
        trial: TrialStatus | None = None,
    ) -> None:
        self.store = store
        self.on_refresh_request = on_refresh_request
        self.on_exit_request = on_exit_request
        self.demo_mode = demo_mode
        self.trial = trial
        self.root: tk.Tk | None = None
        self._poll_ms = 1000
        self._wrap_widgets: list[tk.Misc] = []
        self._pad = 36  # approximate horizontal chrome for wraplength
        self._diagnose: DiagnoseWindow | None = None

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
        root.geometry("560x620")
        root.minsize(440, 420)
        self.root = root
        self._wrap_widgets = []

        frame = ttk.Frame(root, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)

        # Version badge — top-right; wraps if the window is narrow.
        header = ttk.Frame(frame)
        header.pack(fill=tk.X, pady=(0, 6))
        title_lbl = ttk.Label(
            header, text="Anti AI Hacker", font=("Segoe UI", 11, "bold")
        )
        title_lbl.pack(side=tk.LEFT, anchor=tk.NW)
        self.version_lbl = ttk.Label(
            header,
            text=display_version(demo_mode=self.demo_mode),
            foreground="#64748b",
            font=("Segoe UI", 9),
            justify=tk.RIGHT,
            wraplength=200,
        )
        self.version_lbl.pack(side=tk.RIGHT, anchor=tk.NE)
        self._wrap_widgets.append(self.version_lbl)

        if self.demo_mode:
            self.demo_banner = tk.Label(
                frame,
                text="DEMO MODE — synthetic traffic only · no real host monitoring",
                bg="#b45309",
                fg="#fff7ed",
                font=("Segoe UI", 10, "bold"),
                padx=8,
                pady=6,
                justify=tk.LEFT,
                anchor="w",
                wraplength=500,
            )
            self.demo_banner.pack(fill=tk.X, pady=(0, 8))
            self._wrap_widgets.append(self.demo_banner)

        if self.trial and self.trial.active:
            self.trial_banner = tk.Label(
                frame,
                text=f"Trial: {self.trial.days_remaining} day(s) remaining",
                bg="#0f766e",
                fg="#ecfdf5",
                font=("Segoe UI", 10, "bold"),
                padx=8,
                pady=4,
                justify=tk.LEFT,
                anchor="w",
                wraplength=500,
            )
            self.trial_banner.pack(fill=tk.X, pady=(0, 8))
            self._wrap_widgets.append(self.trial_banner)

        # Synthetic-only detection label + safety disclaimer (demo + personal).
        self.synth = tk.Label(
            frame,
            text="Detection: synthetic / lab traffic only",
            bg="#1e293b",
            fg="#e2e8f0",
            font=("Segoe UI", 9, "bold"),
            padx=8,
            pady=4,
            anchor="w",
            justify=tk.LEFT,
            wraplength=500,
        )
        self.synth.pack(fill=tk.X, pady=(0, 2))
        self._wrap_widgets.append(self.synth)

        self.disclaimer = tk.Label(
            frame,
            text=SYNTHETIC_STATUS_LINE,
            bg="#fef3c7",
            fg="#78350f",
            font=("Segoe UI", 8),
            wraplength=500,
            justify=tk.LEFT,
            padx=8,
            pady=6,
            anchor="w",
        )
        self.disclaimer.pack(fill=tk.X, pady=(0, 8))
        self._wrap_widgets.append(self.disclaimer)

        # Scrollable summary so long per-pattern / disclaimer text never clips.
        summary_frame = ttk.Frame(frame)
        summary_frame.pack(fill=tk.BOTH, expand=False, pady=(0, 8))
        self.summary = tk.Text(
            summary_frame,
            height=12,
            wrap=tk.WORD,
            font=("Segoe UI", 9),
            relief=tk.FLAT,
            background=root.cget("bg") if "bg" in root.keys() else "#f0f0f0",
            padx=2,
            pady=2,
        )
        summary_scroll = ttk.Scrollbar(
            summary_frame, orient=tk.VERTICAL, command=self.summary.yview
        )
        self.summary.configure(yscrollcommand=summary_scroll.set)
        self.summary.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        summary_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.summary.configure(state=tk.DISABLED)

        mid = ttk.Panedwindow(frame, orient=tk.HORIZONTAL)
        mid.pack(fill=tk.BOTH, expand=True)

        left = ttk.Labelframe(mid, text="Blocked IPs (synthetic)", padding=6)
        right = ttk.Labelframe(mid, text="Recent events", padding=6)
        mid.add(left, weight=1)
        mid.add(right, weight=2)

        self.ip_list = tk.Listbox(left, height=8)
        self.ip_list.pack(fill=tk.BOTH, expand=True)

        # Events as wrapping Text — Listbox cannot wrap long detail lines.
        self.event_text = tk.Text(
            right,
            height=8,
            wrap=tk.WORD,
            font=("Segoe UI", 9),
            relief=tk.FLAT,
        )
        event_scroll = ttk.Scrollbar(
            right, orient=tk.VERTICAL, command=self.event_text.yview
        )
        self.event_text.configure(yscrollcommand=event_scroll.set)
        self.event_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        event_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.event_text.configure(state=tk.DISABLED)

        buttons = ttk.Frame(frame)
        buttons.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(buttons, text="Refresh now", command=self._refresh_clicked).pack(
            side=tk.LEFT
        )
        ttk.Button(
            buttons, text="Check Connection", command=self._diagnose_clicked
        ).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(buttons, text="Close", command=self.close).pack(
            side=tk.RIGHT, padx=(6, 0)
        )
        ttk.Button(buttons, text="Quit Program", command=self._exit_clicked).pack(
            side=tk.RIGHT
        )

        root.bind("<Configure>", self._on_resize, add="+")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self._apply_wraplength()
        self._tick()
        root.mainloop()
        self.root = None

    def _on_resize(self, _event: tk.Event | None = None) -> None:
        self._apply_wraplength()

    def _apply_wraplength(self) -> None:
        if self.root is None:
            return
        try:
            width = max(200, int(self.root.winfo_width()) - self._pad)
        except tk.TclError:
            return
        # Version gets a smaller wrap so the title keeps room on the left.
        version_wrap = max(120, width // 3)
        for widget in self._wrap_widgets:
            try:
                if widget is getattr(self, "version_lbl", None):
                    widget.configure(wraplength=version_wrap)
                else:
                    widget.configure(wraplength=width)
            except tk.TclError:
                continue

    def _set_text_widget(self, widget: tk.Text, content: str) -> None:
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, content)
        widget.configure(state=tk.DISABLED)

    def _open_expired_only(self) -> None:
        """Expired trial: show only the expiry message — no monitoring UI."""
        root = tk.Tk()
        root.title("Anti AI Hacker — Trial Expired")
        root.geometry("420x220")
        root.minsize(360, 180)
        self.root = root
        self._wrap_widgets = []

        frame = ttk.Frame(root, padding=16)
        frame.pack(fill=tk.BOTH, expand=True)

        header = ttk.Frame(frame)
        header.pack(fill=tk.X)
        version_lbl = ttk.Label(
            header,
            text=display_version(demo_mode=True),
            foreground="#64748b",
            font=("Segoe UI", 9),
            justify=tk.RIGHT,
            wraplength=200,
        )
        version_lbl.pack(side=tk.RIGHT)
        self._wrap_widgets.append(version_lbl)

        expired_lbl = tk.Label(
            frame,
            text=EXPIRED_MESSAGE,
            fg="#7f1d1d",
            font=("Segoe UI", 12, "bold"),
            wraplength=360,
            justify=tk.CENTER,
        )
        expired_lbl.pack(expand=True, pady=12)
        self._wrap_widgets.append(expired_lbl)

        help_lbl = ttk.Label(
            frame,
            text="The tray icon remains visible but non-functional. Use Exit on the tray menu.",
            wraplength=360,
            justify=tk.CENTER,
        )
        help_lbl.pack(pady=(0, 8))
        self._wrap_widgets.append(help_lbl)

        btns = ttk.Frame(frame)
        btns.pack(fill=tk.X)
        ttk.Button(btns, text="Close", command=self.close).pack(
            side=tk.RIGHT, padx=(6, 0)
        )
        ttk.Button(btns, text="Quit Program", command=self._exit_clicked).pack(
            side=tk.RIGHT
        )
        root.bind("<Configure>", self._on_resize, add="+")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self._apply_wraplength()
        root.mainloop()
        self.root = None

    def close(self) -> None:
        if self.root is not None:
            try:
                self.root.destroy()
            except tk.TclError:
                pass
            self.root = None

    def _exit_clicked(self) -> None:
        """Close the status UI, then shut down the whole tray app."""
        callback = self.on_exit_request
        self.close()
        if callback is not None:
            callback()

    def _diagnose_clicked(self) -> None:
        if self.trial and self.trial.expired:
            return
        if self._diagnose is None:
            self._diagnose = DiagnoseWindow(parent=self.root)
        self._diagnose.open()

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
        if self.root is None or not hasattr(self, "summary"):
            return
        snap = self.store.snapshot()
        last = (
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(snap.last_eval_at))
            if snap.last_eval_at
            else "never"
        )
        pattern_lines = []
        for name, stats in sorted(snap.by_pattern.items()):
            classified = int(
                stats.get("classified", stats.get("total", stats.get("attack_like", 0)))
                or 0
            )
            blocked = int(stats.get("blocked", 0) or 0)
            slipped = int(stats.get("slipped", 0) or 0)
            # Skip empty benign rows that add noise.
            if name == "benign" and classified == 0 and blocked == 0:
                continue
            if classified == 0 and blocked == 0 and slipped == 0 and not stats.get(
                "attack_like"
            ):
                continue
            label = _pattern_label(name)
            pattern_lines.append(
                f"  • {label}: classified={classified}, blocked={blocked}, "
                f"slipped={slipped}"
            )
        patterns = "\n".join(pattern_lines) or "  (no pattern data yet)"
        mode = (
            "DEMO (synthetic only)"
            if self.demo_mode
            else "Personal (synthetic eval · machine-locked)"
        )
        trial_line = ""
        if self.trial and self.trial.active:
            trial_line = f"Trial: {self.trial.days_remaining} day(s) remaining\n"
        # Compact reminder of key safety points under stats.
        safety = " · ".join(title for title, _ in DISCLAIMER_ITEMS[:3])
        summary = (
            f"Mode: {mode}\n"
            f"{trial_line}"
            f"Last eval: {last}\n"
            f"Classified: {snap.total_classified}   "
            f"Blocked: {snap.blocked}   "
            f"Slipped: {snap.slipped}\n"
            f"Detection: {snap.detection_rate:.1%}   "
            f"FPR: {snap.false_positive_rate:.1%}\n"
            f"Per-pattern (classified / blocked):\n{patterns}\n\n"
            f"Also see About: {safety}; not AV/firewall; no liability; experimental."
        )
        self._set_text_widget(self.summary, summary)

        self.ip_list.delete(0, tk.END)
        for ip in snap.blocked_ips:
            self.ip_list.insert(tk.END, ip)
        if not snap.blocked_ips:
            self.ip_list.insert(tk.END, "(none yet)")

        event_lines: list[str] = []
        for event in snap.recent_events[:40]:
            stamp = time.strftime("%H:%M:%S", time.localtime(event.timestamp))
            ip = f" [{event.client_ip}]" if event.client_ip else ""
            event_lines.append(f"{stamp} {event.kind}{ip}: {event.detail}")
        if not event_lines:
            event_lines = ["(no events yet)"]
        self._set_text_widget(self.event_text, "\n".join(event_lines))
        self._apply_wraplength()


# Friendly labels for tray status (ids remain the metrics keys).
_PATTERN_LABELS = {
    "prompt_injection": "prompt injection",
    "ai_phishing": "phishing",
    "model_poisoning_probe": "poisoning",
    "llm_fuzz_campaign": "tool-abuse / fuzz",
    "vuln_scan_bot": "vuln-scan bot",
    "classic_injection_marker": "classic injection",
    "malformed_payload": "malformed payload",
    "unusual_method": "unusual method",
    "rate_spike": "rate spike",
    "benign": "benign",
}


def _pattern_label(pattern_id: str) -> str:
    return _PATTERN_LABELS.get(pattern_id, pattern_id.replace("_", " "))
