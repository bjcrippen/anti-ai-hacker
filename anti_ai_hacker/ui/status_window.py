"""Small Tk status window opened from the tray."""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk
from typing import Callable

from anti_ai_hacker.ui.build_version import display_version
from anti_ai_hacker.ui.disclaimers import DISCLAIMER_ITEMS, SYNTHETIC_STATUS_LINE
from anti_ai_hacker.ui.status_store import StatusStore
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
        root.geometry("560x560")
        root.minsize(440, 400)
        self.root = root

        frame = ttk.Frame(root, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)

        # Version badge — top-right of the status window.
        header = ttk.Frame(frame)
        header.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(header, text="Anti AI Hacker", font=("Segoe UI", 11, "bold")).pack(
            side=tk.LEFT
        )
        ttk.Label(
            header,
            text=display_version(demo_mode=self.demo_mode),
            foreground="#64748b",
            font=("Segoe UI", 9),
        ).pack(side=tk.RIGHT)

        if self.demo_mode:
            banner = tk.Label(
                frame,
                text="DEMO MODE — synthetic traffic only · no real host monitoring",
                bg="#b45309",
                fg="#fff7ed",
                font=("Segoe UI", 10, "bold"),
                padx=8,
                pady=6,
            )
            banner.pack(fill=tk.X, pady=(0, 8))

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

        # Synthetic-only detection label + safety disclaimer (demo + personal).
        synth = tk.Label(
            frame,
            text="Detection: synthetic / lab traffic only",
            bg="#1e293b",
            fg="#e2e8f0",
            font=("Segoe UI", 9, "bold"),
            padx=8,
            pady=4,
            anchor="w",
        )
        synth.pack(fill=tk.X, pady=(0, 2))
        disclaimer = tk.Label(
            frame,
            text=SYNTHETIC_STATUS_LINE,
            bg="#fef3c7",
            fg="#78350f",
            font=("Segoe UI", 8),
            wraplength=520,
            justify=tk.LEFT,
            padx=8,
            pady=6,
            anchor="w",
        )
        disclaimer.pack(fill=tk.X, pady=(0, 8))

        self.summary = ttk.Label(frame, text="Loading…", justify=tk.LEFT)
        self.summary.pack(anchor=tk.W, pady=(0, 8))

        mid = ttk.Panedwindow(frame, orient=tk.HORIZONTAL)
        mid.pack(fill=tk.BOTH, expand=True)

        left = ttk.Labelframe(mid, text="Blocked IPs (synthetic)", padding=6)
        right = ttk.Labelframe(mid, text="Recent events", padding=6)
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
        ttk.Button(buttons, text="Close", command=self.close).pack(side=tk.RIGHT)

        root.protocol("WM_DELETE_WINDOW", self.close)
        self._tick()
        root.mainloop()
        self.root = None

    def _open_expired_only(self) -> None:
        """Expired trial: show only the expiry message — no monitoring UI."""
        root = tk.Tk()
        root.title("Anti AI Hacker — Trial Expired")
        root.geometry("420x200")
        root.minsize(360, 160)
        self.root = root

        frame = ttk.Frame(root, padding=16)
        frame.pack(fill=tk.BOTH, expand=True)

        header = ttk.Frame(frame)
        header.pack(fill=tk.X)
        ttk.Label(
            header,
            text=display_version(demo_mode=True),
            foreground="#64748b",
            font=("Segoe UI", 9),
        ).pack(side=tk.RIGHT)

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

        ttk.Button(frame, text="Close", command=self.close).pack()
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
                f"  {label}: classified={classified}  blocked={blocked}  "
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
        self.summary.configure(
            text=(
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
