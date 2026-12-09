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
from anti_ai_hacker.ui.theme import (
    COLORS,
    FONTS,
    SPACING,
    apply_window_theme,
)
from anti_ai_hacker.ui.window_close import bind_close_protocol, safe_destroy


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
        apply_window_theme(win)

        pad = SPACING["window"]
        section = SPACING["section"]
        tight = SPACING["tight"]

        frame = ttk.Frame(win, padding=pad)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text="Get Help", style="Title.TLabel").pack(anchor=tk.W)

        ttk.Label(
            frame,
            text=PUBLIC_POST_NOTICE,
            wraplength=420,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(section, section))

        link = tk.Label(
            frame,
            text="View public posts (opens in your browser)",
            fg=COLORS["accent"],
            bg=COLORS["bg"],
            cursor="hand2",
            font=(*FONTS["body"][:2], "underline"),
        )
        link.pack(anchor=tk.W)
        link.bind("<Button-1>", lambda _e: self._open_issues())

        ttk.Label(
            frame,
            text=ISSUES_URL,
            style="Muted.TLabel",
            wraplength=420,
        ).pack(anchor=tk.W, pady=(2, section + tight))

        ttk.Label(
            frame,
            text="What do you want to share?",
            style="Summary.TLabel",
        ).pack(anchor=tk.W, pady=(0, tight))

        for choice in SUPPORT_CHOICES:
            ttk.Button(
                frame,
                text=choice.button_label,
                command=lambda key=choice.key: self._choose(key),
            ).pack(fill=tk.X, pady=3)

        ttk.Button(frame, text="Close", command=self.close).pack(
            anchor=tk.E, pady=(pad, 0)
        )

        bind_close_protocol(win, self.close)

        if self._owns_root:
            win.mainloop()  # type: ignore[union-attr]

    def close(self) -> None:
        root = self.root
        self.root = None
        if root is None:
            return
        safe_destroy(root, quit_mainloop=self._owns_root)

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
        apply_window_theme(note)

        section = SPACING["section"]
        frame = ttk.Frame(note, padding=SPACING["window"])
        frame.pack(fill=tk.BOTH, expand=True)

        headline = (
            "Browser opened"
            if opened
            else "Could not open the browser automatically"
        )
        ttk.Label(frame, text=headline, style="Title.TLabel").pack(anchor=tk.W)

        body = AFTER_OPEN_NOTE
        if not opened:
            body = (
                "Please open this link in your browser to finish your public post:\n"
                f"{ISSUES_URL}/new\n\n"
                + AFTER_OPEN_NOTE
            )
        ttk.Label(frame, text=body, wraplength=400, justify=tk.LEFT).pack(
            anchor=tk.W, pady=(section, section)
        )

        link = tk.Label(
            frame,
            text="Open list of public posts",
            fg=COLORS["accent"],
            bg=COLORS["bg"],
            cursor="hand2",
            font=(*FONTS["body"][:2], "underline"),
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
            style="Muted.TLabel",
            wraplength=400,
        ).pack(anchor=tk.W, pady=(2, section))

        ttk.Label(
            frame,
            text=(
                "If GitHub shows your new post’s address in the browser, "
                "that is the link to share. This app cannot detect it for you."
            ),
            wraplength=400,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(0, section))

        ttk.Button(
            frame,
            text="OK",
            style="Accent.TButton",
            command=lambda: safe_destroy(note, quit_mainloop=False),
        ).pack(anchor=tk.E)
        bind_close_protocol(
            note, lambda: safe_destroy(note, quit_mainloop=False)
        )


def open_support_dialog(
    parent: tk.Misc | None = None,
    *,
    demo_mode: bool = False,
    opener: Callable[[str], bool] | None = None,
) -> None:
    SupportDialog(parent, demo_mode=demo_mode, opener=opener).open()
