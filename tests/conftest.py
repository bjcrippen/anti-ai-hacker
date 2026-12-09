"""Shared pytest fixtures / environment shims for Anti AI Hacker tests."""

from __future__ import annotations

import sys
import types


def _ensure_tkinter_stub() -> None:
    """
    Cloud/Linux images often ship Python without Tk. StatusWindow and related
    UI modules import tkinter at module load; unit tests mock the Tk surface.
    Provide a minimal stub so collection works; real Windows EXE CI still has Tk.
    """
    if "tkinter" in sys.modules:
        return
    try:
        import tkinter  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    tk = types.ModuleType("tkinter")
    tk.TclError = type("TclError", (Exception,), {})
    tk.BOTH = "both"
    tk.X = "x"
    tk.Y = "y"
    tk.LEFT = "left"
    tk.RIGHT = "right"
    tk.TOP = "top"
    tk.BOTTOM = "bottom"
    tk.W = "w"
    tk.E = "e"
    tk.N = "n"
    tk.S = "s"
    tk.HORIZONTAL = "horizontal"
    tk.VERTICAL = "vertical"
    tk.DISABLED = "disabled"
    tk.NORMAL = "normal"
    tk.WORD = "word"
    tk.END = "end"
    tk.Tk = type("Tk", (), {})
    tk.Toplevel = type("Toplevel", (), {})
    tk.Frame = type("Frame", (), {})
    tk.Label = type("Label", (), {})
    tk.Button = type("Button", (), {})
    tk.Text = type("Text", (), {})
    tk.Listbox = type("Listbox", (), {})
    tk.Scrollbar = type("Scrollbar", (), {})
    tk.Canvas = type("Canvas", (), {})
    tk.StringVar = type("StringVar", (), {})
    tk.IntVar = type("IntVar", (), {})
    tk.BooleanVar = type("BooleanVar", (), {})
    tk.messagebox = types.ModuleType("tkinter.messagebox")
    tk.messagebox.showinfo = lambda *a, **k: None
    tk.messagebox.showerror = lambda *a, **k: None
    tk.messagebox.showwarning = lambda *a, **k: None
    tk.messagebox.askyesno = lambda *a, **k: False
    tk.simpledialog = types.ModuleType("tkinter.simpledialog")
    tk.simpledialog.askstring = lambda *a, **k: None
    tk.ttk = types.ModuleType("tkinter.ttk")
    for name in (
        "Frame",
        "Label",
        "Button",
        "Style",
        "Panedwindow",
        "Labelframe",
        "Progressbar",
        "Scrollbar",
        "Entry",
    ):
        setattr(tk.ttk, name, type(name, (), {}))
    sys.modules["tkinter"] = tk
    sys.modules["tkinter.messagebox"] = tk.messagebox
    sys.modules["tkinter.simpledialog"] = tk.simpledialog
    sys.modules["tkinter.ttk"] = tk.ttk


_ensure_tkinter_stub()
