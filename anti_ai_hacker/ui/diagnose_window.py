"""Check Connection / Diagnose dialog opened from the status window."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from anti_ai_hacker.ui.diagnose import (
    DiagnoseOutcome,
    DiagnoseResult,
    apply_always_allow,
    apply_session_allow,
    diagnose_app,
    suggested_apps,
)


class DiagnoseWindow:
    def __init__(self, parent: tk.Misc | None = None) -> None:
        self.parent = parent
        self.root: tk.Toplevel | tk.Tk | None = None
        self._last: DiagnoseResult | None = None

    def open(self) -> None:
        if self.root is not None:
            try:
                self.root.lift()
                self.root.focus_force()
                return
            except tk.TclError:
                self.root = None

        if self.parent is not None:
            root: tk.Toplevel | tk.Tk = tk.Toplevel(self.parent)
            root.transient(self.parent)
        else:
            root = tk.Tk()
        root.title("Check Connection — Diagnose")
        root.geometry("520x360")
        root.minsize(440, 300)
        self.root = root

        frame = ttk.Frame(root, padding=12)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(
            frame,
            text="Check whether an app would pass the buffer path.",
            wraplength=480,
        ).pack(anchor=tk.W)

        form = ttk.Frame(frame)
        form.pack(fill=tk.X, pady=(10, 6))
        ttk.Label(form, text="App name").grid(row=0, column=0, sticky=tk.W, padx=(0, 8))
        self.app_var = tk.StringVar(value="chrome.exe")
        self.app_box = ttk.Combobox(
            form, textvariable=self.app_var, values=suggested_apps(), width=36
        )
        self.app_box.grid(row=0, column=1, sticky=tk.EW)
        ttk.Label(form, text="Publisher (optional)").grid(
            row=1, column=0, sticky=tk.W, padx=(0, 8), pady=(6, 0)
        )
        self.pub_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.pub_var, width=38).grid(
            row=1, column=1, sticky=tk.EW, pady=(6, 0)
        )
        form.columnconfigure(1, weight=1)

        actions = ttk.Frame(frame)
        actions.pack(fill=tk.X, pady=(4, 8))
        ttk.Button(actions, text="Check Connection", command=self._run).pack(
            side=tk.LEFT
        )

        self.result = tk.Text(frame, height=8, wrap=tk.WORD, font=("Segoe UI", 9))
        self.result.pack(fill=tk.BOTH, expand=True)
        self.result.insert(tk.END, "Pick or type an app name, then click Check Connection.")
        self.result.configure(state=tk.DISABLED)

        self.fix_btns = ttk.Frame(frame)
        self.fix_btns.pack(fill=tk.X, pady=(8, 0))
        self.always_btn = ttk.Button(
            self.fix_btns,
            text="Always Allow (whitelist)",
            command=self._always_allow,
            state=tk.DISABLED,
        )
        self.always_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.session_btn = ttk.Button(
            self.fix_btns,
            text="Allow this session",
            command=self._session_allow,
            state=tk.DISABLED,
        )
        self.session_btn.pack(side=tk.LEFT)
        ttk.Button(self.fix_btns, text="Close", command=self.close).pack(side=tk.RIGHT)

        root.protocol("WM_DELETE_WINDOW", self.close)
        if isinstance(root, tk.Tk):
            root.mainloop()
            self.root = None

    def _set_result(self, text: str) -> None:
        self.result.configure(state=tk.NORMAL)
        self.result.delete("1.0", tk.END)
        self.result.insert(tk.END, text)
        self.result.configure(state=tk.DISABLED)

    def _run(self) -> None:
        result = diagnose_app(self.app_var.get(), self.pub_var.get())
        self._last = result
        lines = [
            result.plain,
            "",
            f"App: {result.app_name or '(none)'}",
        ]
        if result.publisher:
            lines.append(f"Publisher: {result.publisher}")
        if result.detail and result.detail not in ("trusted_bypass", "not_trusted"):
            lines.append(f"Details: {result.detail}")
        if result.score:
            lines.append(f"Score: {result.score:.2f}")
        self._set_result("\n".join(lines))

        # Offer whitelist / session allow when blocked or flagged.
        offer_fix = result.can_whitelist and result.outcome in (
            DiagnoseOutcome.BLOCKED,
            DiagnoseOutcome.FLAGGED,
        )
        state = tk.NORMAL if offer_fix else tk.DISABLED
        self.always_btn.configure(state=state)
        self.session_btn.configure(state=state)

    def _always_allow(self) -> None:
        if not self._last:
            return
        msg = apply_always_allow(self._last.app_name, self._last.publisher)
        messagebox.showinfo("Whitelist", msg, parent=self.root)
        self._run()

    def _session_allow(self) -> None:
        if not self._last:
            return
        msg = apply_session_allow(self._last.app_name, self._last.publisher)
        messagebox.showinfo("Session allow", msg, parent=self.root)
        self._set_result(msg + "\n\nRun Check Connection again to confirm.")

    def close(self) -> None:
        if self.root is not None:
            try:
                self.root.destroy()
            except tk.TclError:
                pass
            self.root = None
