"""
Shared visual tokens for Status / dialogs (Tkinter + ttk).

Approved preview: Project store ``media/status-theme-preview-target1.png``
(2026-12-08). Defense teal/slate palette aligned with the tray shield.
Prefer clear hierarchy and contrast over decoration. Call
``apply_window_theme`` once per Tk root before packing widgets.
"""

from __future__ import annotations

from typing import Any

# Hex colors — keep in sync with Status banners / listboxes.
COLORS: dict[str, str] = {
    "bg": "#f1f5f9",
    "surface": "#ffffff",
    "text": "#0f172a",
    "text_secondary": "#1e293b",
    "muted": "#64748b",
    "border": "#cbd5e1",
    "accent": "#0f766e",
    "accent_fg": "#ecfdf5",
    "list_bg": "#f8fafc",
    "list_fg": "#0f172a",
    "list_select_bg": "#0f766e",
    "list_select_fg": "#ecfdf5",
    "banner_bg": "#0f172a",
    "banner_fg": "#e2e8f0",
    "demo_bg": "#b45309",
    "demo_fg": "#fff7ed",
    "trial_bg": "#0f766e",
    "trial_fg": "#ecfdf5",
    "danger_fg": "#7f1d1d",
}

FONTS: dict[str, tuple[str, int] | tuple[str, int, str]] = {
    "brand": ("Segoe UI", 14, "bold"),
    "title": ("Segoe UI", 12, "bold"),
    "body": ("Segoe UI", 9),
    "body_bold": ("Segoe UI", 9, "bold"),
    "summary": ("Segoe UI", 10),
    "banner": ("Segoe UI", 9),
    "banner_emphasis": ("Segoe UI", 10, "bold"),
    "muted": ("Segoe UI", 9),
    "list": ("Segoe UI", 9),
}

SPACING: dict[str, int] = {
    "window": 12,
    "section": 8,
    "tight": 4,
    "button_gap": 8,
    # Banner chrome — match approved Status preview (full-bleed top strip).
    "banner_padx": 12,
    "banner_pady": 6,
    # List Labelframe inner pad (Blocked IPs / Recent events / threat lists).
    "pane": 8,
    # Hairline above pinned action bar: more air above lists, tight to buttons.
    "separator_top": 8,
    "separator_bottom": 4,
    # Breathing room inside the action-button row.
    "action_bar_pady": 2,
}


def apply_window_theme(root: Any) -> Any:
    """
    Configure ttk Style + root background for a Status/dialog window.

    Returns the Style object. Uses the ``clam`` theme when available for
    consistent cross-platform colors.
    """
    from tkinter import ttk

    try:
        root.configure(background=COLORS["bg"])
    except Exception:  # noqa: BLE001 — some platforms reject bg on Tk
        pass

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:  # noqa: BLE001
        pass

    style.configure("TFrame", background=COLORS["bg"])
    style.configure(
        "TLabel",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        font=FONTS["body"],
    )
    style.configure(
        "TLabelframe",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["border"],
        darkcolor=COLORS["border"],
    )
    style.configure(
        "TLabelframe.Label",
        background=COLORS["bg"],
        foreground=COLORS["text_secondary"],
        font=FONTS["body_bold"],
    )
    style.configure(
        "TPanedwindow",
        background=COLORS["bg"],
    )
    style.configure(
        "TSeparator",
        background=COLORS["border"],
    )
    style.configure(
        "Vertical.TScrollbar",
        background=COLORS["border"],
        troughcolor=COLORS["bg"],
        arrowcolor=COLORS["text_secondary"],
        bordercolor=COLORS["border"],
    )
    style.configure(
        "TButton",
        font=FONTS["body"],
        padding=4,
        background=COLORS["surface"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["surface"],
        darkcolor=COLORS["border"],
    )
    try:
        style.map(
            "TButton",
            background=[("active", COLORS["border"]), ("pressed", COLORS["border"])],
            foreground=[("active", COLORS["text"])],
        )
    except Exception:  # noqa: BLE001
        pass
    style.configure(
        "Accent.TButton",
        font=FONTS["body"],
        padding=4,
        background=COLORS["accent"],
        foreground=COLORS["accent_fg"],
        bordercolor=COLORS["accent"],
        lightcolor=COLORS["accent"],
        darkcolor=COLORS["accent"],
    )
    try:
        style.map(
            "Accent.TButton",
            background=[("active", COLORS["accent"]), ("pressed", COLORS["accent"])],
            foreground=[("active", COLORS["accent_fg"])],
        )
    except Exception:  # noqa: BLE001
        pass
    style.configure(
        "Brand.TLabel",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        font=FONTS["brand"],
    )
    style.configure(
        "Muted.TLabel",
        background=COLORS["bg"],
        foreground=COLORS["muted"],
        font=FONTS["muted"],
    )
    style.configure(
        "Summary.TLabel",
        background=COLORS["bg"],
        foreground=COLORS["text_secondary"],
        font=FONTS["summary"],
    )
    style.configure(
        "Title.TLabel",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        font=FONTS["title"],
    )
    style.configure(
        "ActionBar.TFrame",
        background=COLORS["bg"],
    )
    return style


def style_listbox(listbox: Any) -> None:
    """Apply high-contrast list styling to a tk.Listbox."""
    listbox.configure(
        background=COLORS["list_bg"],
        foreground=COLORS["list_fg"],
        selectbackground=COLORS["list_select_bg"],
        selectforeground=COLORS["list_select_fg"],
        font=FONTS["list"],
        borderwidth=1,
        highlightthickness=1,
        highlightbackground=COLORS["border"],
        highlightcolor=COLORS["accent"],
        relief="solid",
        activestyle="none",
    )


def style_banner(label: Any, *, kind: str = "info") -> None:
    """Apply banner colors (info / demo / trial / danger)."""
    if kind == "demo":
        bg, fg, font = COLORS["demo_bg"], COLORS["demo_fg"], FONTS["banner_emphasis"]
    elif kind == "trial":
        bg, fg, font = COLORS["trial_bg"], COLORS["trial_fg"], FONTS["banner_emphasis"]
    elif kind == "danger":
        bg, fg, font = COLORS["bg"], COLORS["danger_fg"], FONTS["title"]
    else:
        bg, fg, font = COLORS["banner_bg"], COLORS["banner_fg"], FONTS["banner"]
    label.configure(bg=bg, fg=fg, font=font)
