"""
Visible click-outcome feedback (Tk messagebox) for tray + Status actions.

Status event-log lines alone are invisible when the Status window is closed.
Every user-initiated action that can succeed, fail, or no-op should surface a
messagebox (or open a dedicated dialog) via these helpers.
"""

from __future__ import annotations

from typing import Literal

FeedbackKind = Literal["info", "error", "warning"]


def tk_dialog_root():
    """
    Transient Tk parent that can surface messageboxes from tray/background
    threads. Withdrawn roots alone often leave dialogs behind other windows.
    """
    import tkinter as tk

    root = tk.Tk()
    root.title("Anti AI Hacker")
    root.geometry("1x1+50+50")
    try:
        root.attributes("-topmost", True)
    except tk.TclError:
        pass
    try:
        root.deiconify()
        root.lift()
        root.focus_force()
    except tk.TclError:
        pass
    try:
        root.update_idletasks()
        root.update()
    except tk.TclError:
        pass
    try:
        root.withdraw()
    except tk.TclError:
        pass
    return root


def show_outcome(
    title: str,
    message: str,
    *,
    kind: FeedbackKind = "info",
    parent=None,
) -> None:
    """
    Show a blocking outcome dialog (success / failure / no-op).

    ``parent`` may be an existing Tk widget; when omitted a transient root is
    created (safe from tray threads).
    """
    try:
        from tkinter import messagebox
    except Exception:  # noqa: BLE001
        return

    owns_root = parent is None
    root = parent
    if owns_root:
        try:
            root = tk_dialog_root()
        except Exception:  # noqa: BLE001
            # Still show the dialog — silent return left Check for updates /
            # tray outcomes invisible when transient root creation failed.
            root = None
            owns_root = False
    try:
        if kind == "error":
            messagebox.showerror(title, message, parent=root)
        elif kind == "warning":
            messagebox.showwarning(title, message, parent=root)
        else:
            messagebox.showinfo(title, message, parent=root)
    finally:
        if owns_root and root is not None:
            from anti_ai_hacker.ui.window_close import safe_destroy

            safe_destroy(root, quit_mainloop=True)


def show_info(title: str, message: str, *, parent=None) -> None:
    show_outcome(title, message, kind="info", parent=parent)


def show_error(title: str, message: str, *, parent=None) -> None:
    show_outcome(title, message, kind="error", parent=parent)


def show_warning(title: str, message: str, *, parent=None) -> None:
    show_outcome(title, message, kind="warning", parent=parent)


def ask_yes_no(
    title: str,
    message: str,
    *,
    parent=None,
    default_no: bool = True,
) -> bool:
    """
    Blocking Yes/No prompt for tray / background threads.

    ``default_no=True`` (the default) makes Enter / keyboard activate **No**,
    so tray Enter storms after Status Close cannot accidentally confirm Exit.
    """
    try:
        from tkinter import messagebox
    except Exception:  # noqa: BLE001
        return False

    owns_root = parent is None
    root = parent
    if owns_root:
        try:
            root = tk_dialog_root()
        except Exception:  # noqa: BLE001
            root = None
            owns_root = False
    try:
        default = messagebox.NO if default_no else messagebox.YES
        return bool(
            messagebox.askyesno(title, message, parent=root, default=default)
        )
    except Exception:  # noqa: BLE001
        return False
    finally:
        if owns_root and root is not None:
            from anti_ai_hacker.ui.window_close import safe_destroy

            safe_destroy(root, quit_mainloop=True)
