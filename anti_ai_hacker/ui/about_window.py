"""About / Help / first-run disclaimer dialogs."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from anti_ai_hacker import __version__
from anti_ai_hacker.ui.disclaimers import (
    ABOUT_TITLE,
    DISCLAIMER_ITEMS,
    FIRST_RUN_TITLE,
    SYNTHETIC_STATUS_LINE,
    acknowledge_first_run,
    has_acknowledged_first_run,
)


class AboutWindow:
    def __init__(self) -> None:
        self.root: tk.Tk | None = None

    def open(self, *, first_run: bool = False) -> None:
        if self.root is not None and not first_run:
            try:
                self.root.lift()
                self.root.focus_force()
                return
            except tk.TclError:
                self.root = None

        root = tk.Tk()
        root.title(FIRST_RUN_TITLE if first_run else ABOUT_TITLE)
        root.geometry("560x520")
        root.minsize(480, 400)
        self.root = root

        frame = ttk.Frame(root, padding=12)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(
            frame,
            text="Anti AI Hacker",
            font=("Segoe UI", 14, "bold"),
        ).pack(anchor=tk.W)
        ttk.Label(
            frame,
            text=f"Version {__version__}",
            foreground="#555",
        ).pack(anchor=tk.W, pady=(0, 6))

        syn = tk.Label(
            frame,
            text=SYNTHETIC_STATUS_LINE,
            bg="#fef3c7",
            fg="#78350f",
            font=("Segoe UI", 9),
            wraplength=520,
            justify=tk.LEFT,
            padx=8,
            pady=6,
        )
        syn.pack(fill=tk.X, pady=(0, 10))

        canvas = tk.Canvas(frame, highlightthickness=0)
        scroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=canvas.yview)
        inner = ttk.Frame(canvas)
        inner.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all")),
        )
        canvas.create_window((0, 0), window=inner, anchor=tk.NW)
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        for title, body in DISCLAIMER_ITEMS:
            ttk.Label(inner, text=title, font=("Segoe UI", 10, "bold")).pack(
                anchor=tk.W, pady=(8, 2)
            )
            ttk.Label(inner, text=body, wraplength=500, justify=tk.LEFT).pack(
                anchor=tk.W
            )

        btns = ttk.Frame(root, padding=(12, 0, 12, 12))
        btns.pack(fill=tk.X)
        if first_run:
            ttk.Button(
                btns,
                text="I understand — continue",
                command=self._ack_and_close,
            ).pack(side=tk.RIGHT)
        else:
            ttk.Button(btns, text="Close", command=self.close).pack(side=tk.RIGHT)

        root.protocol("WM_DELETE_WINDOW", self._ack_and_close if first_run else self.close)
        root.mainloop()
        self.root = None

    def _ack_and_close(self) -> None:
        acknowledge_first_run()
        self.close()

    def close(self) -> None:
        if self.root is not None:
            try:
                self.root.destroy()
            except tk.TclError:
                pass
            self.root = None


def show_first_run_if_needed() -> None:
    if has_acknowledged_first_run():
        return
    AboutWindow().open(first_run=True)
