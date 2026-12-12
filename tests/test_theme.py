"""Unit tests for shared Status / dialog visual tokens."""

from __future__ import annotations

from anti_ai_hacker.ui import theme


def test_theme_colors_match_approved_preview() -> None:
    assert theme.COLORS["bg"] == "#f1f5f9"
    assert theme.COLORS["text"] == "#0f172a"
    assert theme.COLORS["accent"] == "#0f766e"
    assert theme.COLORS["list_select_bg"] == "#0f766e"
    assert theme.COLORS["muted"] == "#64748b"


def test_theme_spacing_and_brand_font() -> None:
    assert theme.SPACING["window"] == 12
    assert theme.SPACING["section"] == 8
    assert theme.SPACING["banner_padx"] == 12
    assert theme.SPACING["banner_pady"] == 6
    assert theme.SPACING["pane"] == 8
    assert theme.SPACING["separator_top"] == 8
    assert theme.SPACING["separator_bottom"] == 4
    assert theme.SPACING["action_bar_pady"] == 2
    assert theme.FONTS["brand"] == ("Segoe UI", 14, "bold")
    assert theme.FONTS["summary"] == ("Segoe UI", 10)


def test_style_banner_kinds_set_expected_colors() -> None:
    class FakeLabel:
        def __init__(self) -> None:
            self.kwargs: dict = {}

        def configure(self, **kwargs):  # type: ignore[no-untyped-def]
            self.kwargs.update(kwargs)

    info = FakeLabel()
    theme.style_banner(info, kind="info")
    assert info.kwargs["bg"] == theme.COLORS["banner_bg"]
    assert info.kwargs["fg"] == theme.COLORS["banner_fg"]

    demo = FakeLabel()
    theme.style_banner(demo, kind="demo")
    assert demo.kwargs["bg"] == theme.COLORS["demo_bg"]

    trial = FakeLabel()
    theme.style_banner(trial, kind="trial")
    assert trial.kwargs["bg"] == theme.COLORS["trial_bg"]

    danger = FakeLabel()
    theme.style_banner(danger, kind="danger")
    assert danger.kwargs["fg"] == theme.COLORS["danger_fg"]


def test_style_listbox_sets_selection_contrast() -> None:
    class FakeList:
        def __init__(self) -> None:
            self.kwargs: dict = {}

        def configure(self, **kwargs):  # type: ignore[no-untyped-def]
            self.kwargs.update(kwargs)

    box = FakeList()
    theme.style_listbox(box)
    assert box.kwargs["selectbackground"] == theme.COLORS["list_select_bg"]
    assert box.kwargs["selectforeground"] == theme.COLORS["list_select_fg"]
    assert box.kwargs["background"] == theme.COLORS["list_bg"]


def test_theme_token_invariants_no_purple_bias() -> None:
    """Regression: approved teal/slate tokens stay stable (V10 cloud slice)."""
    required = {
        "bg",
        "surface",
        "text",
        "muted",
        "accent",
        "list_select_bg",
        "banner_bg",
        "demo_bg",
        "trial_bg",
        "danger_fg",
    }
    assert required <= set(theme.COLORS)
    # Accent stays defense teal — not purple-on-white cluster.
    assert theme.COLORS["accent"].lower() == "#0f766e"
    assert theme.COLORS["list_select_bg"].lower() == "#0f766e"
    for key, value in theme.COLORS.items():
        assert value.startswith("#") and len(value) == 7, key
        lowered = value.lower()
        assert "7c3aed" not in lowered  # common purple
        assert "8b5cf6" not in lowered


def test_theme_font_keys_cover_status_chrome() -> None:
    for key in ("brand", "title", "body", "summary", "banner", "list", "muted"):
        assert key in theme.FONTS
        assert theme.FONTS[key][0] == "Segoe UI"


def test_theme_surface_and_border_tokens() -> None:
    """Pinned action bar / Labelframe edges use surface + border slate tokens."""
    assert theme.COLORS["surface"] == "#ffffff"
    assert theme.COLORS["border"] == "#cbd5e1"
    assert theme.COLORS["text_secondary"] == "#1e293b"
    assert theme.COLORS["accent_fg"] == "#ecfdf5"
