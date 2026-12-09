"""Tray / brand icon clarity tests."""

from __future__ import annotations

from anti_ai_hacker.ui.icon_factory import create_tray_glyph, create_tray_image


def test_tray_glyph_size_and_teal_pixel() -> None:
    img = create_tray_glyph(32, grayed=False)
    assert img.size == (32, 32)
    assert img.mode == "RGBA"
    # Center-ish pixel should be teal fill #0f766e.
    px = img.getpixel((16, 16))
    assert px[:3] == (15, 118, 110)


def test_small_tray_image_uses_glyph_not_busy_downscale() -> None:
    img16 = create_tray_image(16)
    img32 = create_tray_image(32)
    assert img16.size == (16, 16)
    assert img32.size == (32, 32)
    # Opaque shield pixels present (not empty transparent).
    assert any(p[3] > 0 for p in img16.getdata())
    assert any(p[3] > 0 for p in img32.getdata())


def test_grayed_glyph_is_desaturated() -> None:
    color = create_tray_glyph(32, grayed=False).getpixel((16, 16))
    gray = create_tray_glyph(32, grayed=True).getpixel((16, 16))
    assert color[:3] != gray[:3]
