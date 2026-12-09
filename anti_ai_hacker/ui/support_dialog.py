"""Tk Get Help chooser and after-open note (demo + personal)."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable

from anti_ai_hacker.ui.support import (
    AFTER_OPEN_NOTE,
    ISSUES_URL,
    PUBLIC_POST_NOTICE,
    SUPPORT_CHOICES,
    open_issues_list,
    open_support_issue,
)


class SupportDialog:
    """Plain-language chooser: Bug / Question / Feature → browser + follow-up."""

    def __init__(
        self,
        parent: tk.Misc | None = None,
        *,
        demo_mode: bool = False,
        opener: Callable[[str], bool] | None = None,
    ) -> None:
        self.parent = parent
        self.demo_mode = demo_mode
        self.opener = opener
        self._owns_root = parent is None
        self.root: tk.Misc | None = None

    def open(self) -> None:
        if self.parent is not None:
            win: tk.Misc = tk.Toplevel(self.parent)
            try:
                win.transient(self.parent)  # type: ignore[attr-defined]
            except tk.TclError:
                pass
        else:
            win = tk.Tk()
        self.root = win
        win.title("Get Help")  # type: ignore[union-attr]
        win.geometry("460x360")  # type: ignore[union-attr]
        win.minsize(400, 320)  # type: ignore[union-attr]

        frame = ttk.Frame(win, padding=14)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(
            frame,
            text="Get Help",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor=tk.W)

        ttk.Label(
            frame,
            text=PUBLIC_POST_NOTICE,
            wraplength=420,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(8, 10))

        link = tk.Label(
            frame,
            text="View public posts (opens in your browser)",
            fg="#0f766e",
            cursor="hand2",
            font=("Segoe UI", 9, "underline"),
        )
        link.pack(anchor=tk.W)
        link.bind("<Button-1>", lambda _e: self._open_issues())

        ttk.Label(
            frame,
            text=ISSUES_URL,
            foreground="#64748b",
            font=("Segoe UI", 8),
            wraplength=420,
        ).pack(anchor=tk.W, pady=(2, 12))

        ttk.Label(
            frame,
            text="What do you want to share?",
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor=tk.W, pady=(0, 6))

        for choice in SUPPORT_CHOICES:
            ttk.Button(
                frame,
                text=choice.button_label,
                command=lambda key=choice.key: self._choose(key),
            ).pack(fill=tk.X, pady=3)

        ttk.Button(frame, text="Close", command=self.close).pack(
            anchor=tk.E, pady=(14, 0)
        )

        try:
            win.protocol("WM_DELETE_WINDOW", self.close)  # type: ignore[union-attr]
        except tk.TclError:
            pass

        if self._owns_root:
            win.mainloop()  # type: ignore[union-attr]

    def close(self) -> None:
        if self.root is None:
            return
        try:
            self.root.destroy()
        except tk.TclError:
            pass
        self.root = None

    def _open_issues(self) -> None:
        try:
            opened = open_issues_list(opener=self.opener)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(
                "Could not open browser",
                f"Failed to open public posts:\n{exc}\n\n{ISSUES_URL}",
                parent=self.root,
            )
            return
        if opened:
            messagebox.showinfo(
                "Browser opened",
                f"Opened the list of public posts:\n{ISSUES_URL}",
                parent=self.root,
            )
        else:
            messagebox.showerror(
                "Could not open browser",
                f"Please open this link manually:\n{ISSUES_URL}",
                parent=self.root,
            )

    def _choose(self, key: str) -> None:
        try:
            opened, _create_url = open_support_issue(
                key, demo_mode=self.demo_mode, opener=self.opener
            )
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(
                "Could not open browser",
                f"Failed to open the public post page:\n{exc}",
                parent=self.root,
            )
            return
        self._show_after_open(opened=opened)

    def _show_after_open(self, *, opened: bool) -> None:
        parent = self.root
        if parent is None:
            return
        note = tk.Toplevel(parent)
        try:
            note.transient(parent)  # type: ignore[attr-defined]
        except tk.TclError:
            pass
        note.title("Submitted in your browser")
        note.geometry("440x260")
        note.minsize(380, 220)

        frame = ttk.Frame(note, padding=14)
        frame.pack(fill=tk.BOTH, expand=True)

        headline = (
            "Browser opened"
            if opened
            else "Could not open the browser automatically"
        )
        ttk.Label(
            frame,
            text=headline,
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor=tk.W)

        body = AFTER_OPEN_NOTE
        if not opened:
            body = (
                "Please open this link in your browser to finish your public post:\n"
                f"{ISSUES_URL}/new\n\n"
                + AFTER_OPEN_NOTE
            )
        ttk.Label(frame, text=body, wraplength=400, justify=tk.LEFT).pack(
            anchor=tk.W, pady=(8, 10)
        )

        link = tk.Label(
            frame,
            text="Open list of public posts",
            fg="#0f766e",
            cursor="hand2",
            font=("Segoe UI", 9, "underline"),
        )
        link.pack(anchor=tk.W)

        def _open_list_from_note(_e: object = None) -> None:
            try:
                ok = open_issues_list(opener=self.opener)
            except Exception as exc:  # noqa: BLE001
                messagebox.showerror(
                    "Could not open browser",
                    f"Failed to open public posts:\n{exc}\n\n{ISSUES_URL}",
                    parent=note,
                )
                return
            if ok:
                messagebox.showinfo(
                    "Browser opened",
                    f"Opened the list of public posts:\n{ISSUES_URL}",
                    parent=note,
                )
            else:
                messagebox.showerror(
                    "Could not open browser",
                    f"Please open this link manually:\n{ISSUES_URL}",
                    parent=note,
                )

        link.bind("<Button-1>", _open_list_from_note)

        ttk.Label(
            frame,
            text=ISSUES_URL,
            foreground="#64748b",
            font=("Segoe UI", 8),
            wraplength=400,
        ).pack(anchor=tk.W, pady=(2, 10))

        ttk.Label(
            frame,
            text=(
                "If GitHub shows your new post’s address in the browser, "
                "that is the link to share. This app cannot detect it for you."
            ),
            wraplength=400,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(0, 10))

        ttk.Button(frame, text="OK", command=note.destroy).pack(anchor=tk.E)
        note.protocol("WM_DELETE_WINDOW", note.destroy)


def open_support_dialog(
    parent: tk.Misc | None = None,
    *,
    demo_mode: bool = False,
    opener: Callable[[str], bool] | None = None,
) -> None:
    SupportDialog(parent, demo_mode=demo_mode, opener=opener).open()
