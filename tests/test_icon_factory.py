"""Tray / brand icon clarity tests."""

from __future__ import annotations

from anti_ai_hacker.ui.icon_factory import create_tray_glyph, create_tray_image


def test_tray_glyph_size_and_face_colors() -> None:
    img = create_tray_glyph(32, grayed=False)
    assert img.size == (32, 32)
    assert img.mode == "RGBA"
    # Warm left face (~210,140,60) and cool right face (~70,160,190).
    warm = img.getpixel((8, 12))
    cool = img.getpixel((24, 12))
    assert warm[:3] == (210, 140, 60)
    assert cool[:3] == (70, 160, 190)
    # Shield teal still present under the faces / below them.
    teal_hits = [
        img.getpixel((x, y))[:3]
        for x in range(32)
        for y in range(32)
        if img.getpixel((x, y))[:3] == (15, 118, 110)
    ]
    assert teal_hits


def test_small_tray_image_uses_glyph_not_busy_downscale() -> None:
    img16 = create_tray_image(16)
    img32 = create_tray_image(32)
    assert img16.size == (16, 16)
    assert img32.size == (32, 32)
    # Opaque shield pixels present (not empty transparent).
    assert any(img16.getpixel((x, y))[3] > 0 for x in range(16) for y in range(16))
    assert any(img32.getpixel((x, y))[3] > 0 for x in range(32) for y in range(32))
    # 16px still carries distinct warm + cool face colors.
    colors16 = {img16.getpixel((x, y))[:3] for x in range(16) for y in range(16)}
    assert (210, 140, 60) in colors16
    assert (70, 160, 190) in colors16


def test_grayed_glyph_is_desaturated() -> None:
    color = create_tray_glyph(32, grayed=False).getpixel((8, 12))
    gray = create_tray_glyph(32, grayed=True).getpixel((8, 12))
    assert color[:3] != gray[:3]
