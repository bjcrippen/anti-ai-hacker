"""Tray UI: last anonymized improvement upload status."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from anti_ai_hacker.ui.improvement_log import (
    improvement_log_path,
    last_upload_summary,
    load_telemetry_state,
)


class TelemetryWindow:
    def __init__(self) -> None:
        self.root: tk.Tk | None = None

    def open(self) -> None:
        if self.root is not None:
            try:
                self.root.lift()
                self.root.focus_force()
                return
            except tk.TclError:
                self.root = None

        root = tk.Tk()
        root.title("Anti AI Hacker — Improvement upload")
        root.geometry("480x280")
        root.minsize(400, 220)
        self.root = root

        frame = ttk.Frame(root, padding=12)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(
            frame,
            text="Anonymized lab telemetry (no hostnames, IPs, or raw process names)",
            wraplength=440,
        ).pack(anchor=tk.W, pady=(0, 8))

        self.body = tk.Text(frame, height=10, wrap=tk.WORD)
        self.body.pack(fill=tk.BOTH, expand=True)
        self._render()

        btns = ttk.Frame(frame)
        btns.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(btns, text="Refresh", command=self._render).pack(side=tk.LEFT)
        ttk.Button(btns, text="Close", command=self.close).pack(side=tk.RIGHT)

        root.protocol("WM_DELETE_WINDOW", self.close)
        root.mainloop()
        self.root = None

    def _render(self) -> None:
        state = load_telemetry_state()
        text = (
            last_upload_summary()
            + f"\n\nLocal log: {improvement_log_path()}"
            + f"\nPending offset: {state.get('pending_offset', 0)}"
            + "\nOffline failures keep local logs until a successful upload."
        )
        self.body.delete("1.0", tk.END)
        self.body.insert(tk.END, text)

    def close(self) -> None:
        if self.root is not None:
            try:
                self.root.destroy()
            except tk.TclError:
                pass
            self.root = None
