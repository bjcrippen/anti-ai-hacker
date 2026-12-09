"""Tray / brand icon clarity tests."""

from __future__ import annotations

from anti_ai_hacker.ui.icon_factory import create_tray_glyph, create_tray_image


TEAL_RIM = (15, 118, 110)
CAPTION_WHITE = (255, 255, 255)
CAPTION_TEAL = (27, 165, 168)
WARM_VISOR = (196, 126, 43)
COOL_VISOR = (27, 165, 168)


def _has_warm_circuit(colors: set[tuple[int, int, int]]) -> bool:
    """Original left face carries warm/amber circuit pixels (not flat circles)."""
    return any(r > 140 and 70 < g < 200 and b < 120 and r > g for r, g, b in colors)


def _has_cool_circuit(colors: set[tuple[int, int, int]]) -> bool:
    """Original right face carries cool teal/cyan circuit pixels."""
    return any(g > 120 and b > 120 and r < 160 and (g + b) > 2 * r for r, g, b in colors)


def test_tray_glyph_size_and_face_colors() -> None:
    img = create_tray_glyph(32, grayed=False)
    assert img.size == (32, 32)
    assert img.mode == "RGBA"
    colors = {img.getpixel((x, y))[:3] for x in range(32) for y in range(32)}
    assert _has_warm_circuit(colors)
    assert _has_cool_circuit(colors)
    # Cool face rim is teal (not white/pale cyan).
    assert TEAL_RIM in colors
    assert (180, 220, 225) not in colors
    # Concept B visors on both face units (warm left / cool right).
    assert WARM_VISOR in colors
    assert COOL_VISOR in colors
    # Mid/face band: no sparkly ultra-bright speckles (visors stay moderated).
    face_band_lums = [
        0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2]
        for y in range(6, 18)
        for x in range(32)
        for c in (img.getpixel((x, y))[:3],)
    ]
    assert max(face_band_lums) < 190
    assert sum(1 for lum in face_band_lums if lum > 175) <= 6


def test_small_tray_image_uses_glyph_not_busy_downscale() -> None:
    img16 = create_tray_image(16)
    img32 = create_tray_image(32)
    assert img16.size == (16, 16)
    assert img32.size == (32, 32)
    # Opaque shield pixels present (not empty transparent).
    assert any(img16.getpixel((x, y))[3] > 0 for x in range(16) for y in range(16))
    assert any(img32.getpixel((x, y))[3] > 0 for x in range(32) for y in range(32))
    # 16px still carries distinct warm + cool circuit cues from source faces.
    colors16 = {img16.getpixel((x, y))[:3] for x in range(16) for y in range(16)}
    assert _has_warm_circuit(colors16)
    assert _has_cool_circuit(colors16)
    colors32 = {img32.getpixel((x, y))[:3] for x in range(32) for y in range(32)}
    assert _has_warm_circuit(colors32)
    assert _has_cool_circuit(colors32)
    # Crisp DAI mark: caption white (D) + caption teal (AI) in the bottom band.
    bottom16 = {
        img16.getpixel((x, y))[:3]
        for x in range(16)
        for y in range(12, 16)
    }
    bottom32 = {
        img32.getpixel((x, y))[:3]
        for x in range(32)
        for y in range(24, 32)
    }
    assert CAPTION_WHITE in bottom16 or CAPTION_WHITE in bottom32
    assert CAPTION_TEAL in bottom16 or CAPTION_TEAL in bottom32


def test_grayed_glyph_is_desaturated() -> None:
    color_img = create_tray_glyph(32, grayed=False)
    gray_img = create_tray_glyph(32, grayed=True)
    # Find a warm-ish circuit pixel in the color glyph, compare same coords grayed.
    warm_xy = next(
        (x, y)
        for x in range(32)
        for y in range(32)
        if (lambda c: c[0] > 140 and 70 < c[1] < 200 and c[2] < 120 and c[0] > c[1])(
            color_img.getpixel((x, y))[:3]
        )
    )
    assert color_img.getpixel(warm_xy)[:3] != gray_img.getpixel(warm_xy)[:3]


def test_tray_glyph_falls_back_when_packaged_assets_missing(monkeypatch) -> None:
    """Degraded host: missing theme/tray PNG still yields 16/32 invariants."""
    import anti_ai_hacker.ui.icon_factory as icons

    monkeypatch.setattr(icons, "_packaged_png", lambda: None)
    img16 = create_tray_image(16)
    img32 = create_tray_image(32)
    assert img16.size == (16, 16)
    assert img32.size == (32, 32)
    assert any(img16.getpixel((x, y))[3] > 0 for x in range(16) for y in range(16))
    colors32 = {img32.getpixel((x, y))[:3] for x in range(32) for y in range(32)}
    assert _has_warm_circuit(colors32) or TEAL_RIM in colors32
    assert _has_cool_circuit(colors32) or TEAL_RIM in colors32


def test_tray_glyph_rejects_eye_like_white_blobs() -> None:
    """Concept A+B invariant: no eye reappearance in face band."""
    img = create_tray_glyph(32, grayed=False)
    # Ultra-bright near-white clusters in mid face would look like eyes.
    bright = [
        (x, y)
        for y in range(8, 18)
        for x in range(32)
        if sum(img.getpixel((x, y))[:3]) > 740
    ]
    assert len(bright) <= 4
