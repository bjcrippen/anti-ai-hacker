"""Tray / brand icon clarity tests."""

from __future__ import annotations

from anti_ai_hacker.ui.icon_factory import create_tray_glyph, create_tray_image


WARM_FACE = (130, 125, 95)
COOL_FACE = (55, 130, 140)


def test_tray_glyph_size_and_face_colors() -> None:
    img = create_tray_glyph(32, grayed=False)
    assert img.size == (32, 32)
    assert img.mode == "RGBA"
    colors = {
        img.getpixel((x, y))[:3] for x in range(32) for y in range(32)
    }
    assert WARM_FACE in colors
    assert COOL_FACE in colors
    # Shield teal still present; faces must not use the loud brand oranges.
    assert (15, 118, 110) in colors
    assert (210, 140, 60) not in colors
    assert (70, 160, 190) not in colors


def test_small_tray_image_uses_glyph_not_busy_downscale() -> None:
    img16 = create_tray_image(16)
    img32 = create_tray_image(32)
    assert img16.size == (16, 16)
    assert img32.size == (32, 32)
    # Opaque shield pixels present (not empty transparent).
    assert any(img16.getpixel((x, y))[3] > 0 for x in range(16) for y in range(16))
    assert any(img32.getpixel((x, y))[3] > 0 for x in range(32) for y in range(32))
    # 16px still carries distinct muted warm + cool face colors.
    colors16 = {img16.getpixel((x, y))[:3] for x in range(16) for y in range(16)}
    assert WARM_FACE in colors16
    assert COOL_FACE in colors16
    # Face feature ink (eyes/mouth) present on both sizes.
    feature = (30, 45, 50)
    assert feature in colors16
    colors32 = {img32.getpixel((x, y))[:3] for x in range(32) for y in range(32)}
    assert feature in colors32


def test_grayed_glyph_is_desaturated() -> None:
    color_img = create_tray_glyph(32, grayed=False)
    gray_img = create_tray_glyph(32, grayed=True)
    # Find a warm-face pixel in the color glyph, compare same coords grayed.
    warm_xy = next(
        (x, y)
        for x in range(32)
        for y in range(32)
        if color_img.getpixel((x, y))[:3] == WARM_FACE
    )
    assert color_img.getpixel(warm_xy)[:3] != gray_img.getpixel(warm_xy)[:3]
