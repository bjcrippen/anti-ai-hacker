"""Create tray / brand icons (Pillow). Prefers packaged Defended-by-AI artwork."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path


def _packaged_png() -> Path | None:
    candidates = [
        Path(__file__).resolve().parents[2]
        / "packaging"
        / "windows"
        / "defended-by-ai-icon.png",
        Path(__file__).resolve().parents[2]
        / "packaging"
        / "windows"
        / "tray-icon.png",
    ]
    # Frozen exe: look next to the bundle / _MEIPASS
    import sys

    if getattr(sys, "frozen", False):
        meipass = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        candidates.extend(
            [
                meipass / "defended-by-ai-icon.png",
                meipass / "tray-icon.png",
                Path(sys.executable).parent / "defended-by-ai-icon.png",
            ]
        )
    for path in candidates:
        if path.is_file():
            return path
    return None


def _draw_mini_face_features(
    draw: object,
    face_cx: int,
    face_cy: int,
    face_r: int,
    *,
    feature: tuple[int, int, int, int],
    toward: int,
) -> None:
    """
    Simple eyes + mouth biased toward the icon center (faces look at each other).

    ``toward``: +1 = look right (left face), -1 = look left (right face).
    """
    # Shift feature cluster toward center, like the large brand art pairing.
    bias = max(1, face_r // 3) * (1 if toward >= 0 else -1)
    fx = face_cx + bias
    eye_y = face_cy - max(1, face_r // 3)
    eye_dx = max(1, face_r // 3)
    if face_r <= 2:
        # 16px: eyes + mouth tip, still center-biased.
        draw.point(  # type: ignore[attr-defined]
            [(fx - 1, eye_y), (fx + 1, eye_y), (fx, face_cy + 1)],
            fill=feature,
        )
        return
    er = max(1, face_r // 5)
    for ex in (fx - eye_dx, fx + eye_dx):
        draw.ellipse(  # type: ignore[attr-defined]
            [ex - er, eye_y - er, ex + er, eye_y + er],
            fill=feature,
        )
    mouth_y = face_cy + max(1, face_r // 3)
    mw = max(1, eye_dx)
    draw.arc(  # type: ignore[attr-defined]
        [fx - mw, mouth_y - er, fx + mw, mouth_y + er + 1],
        start=20,
        end=160,
        fill=feature,
        width=1,
    )


def _render_brand_full(size: int = 512, *, grayed: bool = False):
    """Full procedural brand art (never routes through the 16/32 glyph)."""
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGBA", (size, size), (24, 28, 32, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, size, size], fill=(24, 28, 32, 255))

    cx, cy = size // 2, int(size * 0.42)
    sw, sh = int(size * 0.55), int(size * 0.62)
    left, top = cx - sw // 2, cy - sh // 2
    right, bottom = cx + sw // 2, cy + sh // 2
    shield = [
        (cx, top),
        (right, top + sh * 0.18),
        (right - sw * 0.08, top + sh * 0.55),
        (cx, bottom),
        (left + sw * 0.08, top + sh * 0.55),
        (left, top + sh * 0.18),
    ]
    # Match packaged / large-icon teal family (not a flat Status-token approx).
    fill = (110, 120, 125, 255) if grayed else (2, 70, 80, 255)
    outline = (180, 180, 180, 255) if grayed else (180, 230, 225, 255)
    draw.polygon(shield, fill=fill, outline=outline)
    # Soft inner shade (same family as large art).
    if not grayed and size >= 64:
        inset = max(2, size // 64)
        inner = [
            (cx, top + inset * 2),
            (right - inset, top + sh * 0.18 + inset),
            (right - sw * 0.08 - inset, top + sh * 0.55),
            (cx, bottom - inset * 2),
            (left + sw * 0.08 + inset, top + sh * 0.55),
            (left + inset, top + sh * 0.18 + inset),
        ]
        draw.polygon(inner, fill=(3, 78, 88, 255))

    dot = (200, 200, 200, 255) if grayed else (180, 240, 230, 255)
    for dx, dy in [(-0.12, -0.05), (0.12, -0.05), (0, 0.08), (-0.08, 0.16), (0.08, 0.16)]:
        x, y = cx + int(sw * dx), cy + int(sh * dy)
        r = max(2, size // 80)
        draw.ellipse([x - r, y - r, x + r, y + r], fill=dot)

    warm = (140, 140, 140, 255) if grayed else (210, 140, 60, 255)
    cool = (150, 150, 150, 255) if grayed else (70, 160, 190, 255)
    r = max(6, size // 18)
    draw.ellipse([cx - sw // 3 - r, cy - r, cx - sw // 3 + r, cy + r], fill=warm)
    draw.ellipse([cx + sw // 3 - r, cy - r, cx + sw // 3 + r, cy + r], fill=cool)
    draw.line(
        [(cx, cy - sh // 4), (cx, cy + sh // 5)],
        fill=outline,
        width=max(2, size // 90),
    )

    caption = "Defended by AI"
    try:
        font = ImageFont.truetype("DejaVuSans-Bold.ttf", max(12, size // 14))
    except OSError:
        font = ImageFont.load_default()
    bbox = draw.textbbox((0, 0), caption, font=font)
    tw = bbox[2] - bbox[0]
    tx, ty = (size - tw) // 2, int(size * 0.86)
    draw.text(
        (tx, ty),
        caption,
        fill=(240, 240, 240, 255) if not grayed else (200, 200, 200, 255),
        font=font,
    )
    return img


def _source_icon_scaled(size: int, *, grayed: bool = False):
    """
    Direct LANCZOS small-scale of the packaged source icon (preferred),
    else full procedural brand art. Preserves shield color/shading.

    Crops away the large-icon caption band before scaling so the tray does
    not inherit a blurred ``Defended by AI`` smear.
    """
    from PIL import Image

    packaged = _packaged_png()
    if packaged is not None:
        src = Image.open(packaged).convert("RGBA")
    else:
        src = _render_brand_full(max(256, size * 8), grayed=grayed)
    # Keep shield / faces; drop caption strip (~bottom 22%).
    w, h = src.size
    shield = src.crop((0, 0, w, int(h * 0.78)))
    canvas = Image.new("RGBA", (w, w), (24, 28, 32, 255))
    # Center cropped shield in a square matching source aspect for scale.
    oy = max(0, (w - shield.size[1]) // 2 - int(w * 0.04))
    canvas.paste(shield, (0, oy), shield)
    img = canvas.resize((size, size), Image.Resampling.LANCZOS)
    if grayed:
        gray = img.convert("L").convert("RGBA")
        img = Image.blend(img, gray, 0.75)
    return img


def _draw_aid_mark(
    draw: object,
    size: int,
    *,
    grayed: bool = False,
) -> None:
    """Crisp legible AID label for 16/32 (replaces blurred caption)."""
    from PIL import ImageFont

    fill = (200, 200, 200, 255) if grayed else (236, 253, 245, 255)
    font_size = 5 if size <= 16 else 9
    try:
        font = ImageFont.truetype("DejaVuSans-Bold.ttf", font_size)
    except OSError:
        try:
            font = ImageFont.truetype("DejaVuSans.ttf", font_size)
        except OSError:
            font = ImageFont.load_default()
    text = "AID"
    bbox = draw.textbbox((0, 0), text, font=font)  # type: ignore[attr-defined]
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    x = (size - tw) // 2
    y = size - th - max(1, size // 16)
    # Clear any residual smear under the mark.
    draw.rectangle(  # type: ignore[attr-defined]
        [0, max(0, y - 1), size, size],
        fill=(24, 28, 32, 255),
    )
    draw.text((x, y), text, fill=fill, font=font)  # type: ignore[attr-defined]


def create_tray_glyph(size: int = 32, *, grayed: bool = False):
    """
    16/32 tray: direct small-scale of source shield + refined mini-faces.

    Shield/shading from LANCZOS downscale of packaged (or full brand) art
    with caption cropped out. Overlay muted warm/cool faces that look toward
    each other; cool rim is subtle **teal**. Crisp ``AID`` replaces blurred
    large-icon caption text.
    """
    from PIL import ImageDraw

    img = _source_icon_scaled(size, grayed=grayed)
    draw = ImageDraw.Draw(img)

    cx = size // 2
    # Closer pairing (like large icon), features biased toward center.
    face_r = max(2, size // 6)
    face_y = int(size * 0.38)
    gap = max(face_r + 1, size // 5)
    left_cx = cx - gap
    right_cx = cx + gap

    warm = (125, 125, 125, 255) if grayed else (130, 125, 95, 255)
    cool = (135, 135, 135, 255) if grayed else (55, 130, 140, 255)
    cool_rim = (150, 150, 150, 255) if grayed else (15, 118, 110, 255)
    feature = (90, 90, 90, 255) if grayed else (30, 45, 50, 255)

    draw.ellipse(
        [left_cx - face_r, face_y - face_r, left_cx + face_r, face_y + face_r],
        fill=warm,
    )
    _draw_mini_face_features(
        draw, left_cx, face_y, face_r, feature=feature, toward=1
    )

    draw.ellipse(
        [right_cx - face_r, face_y - face_r, right_cx + face_r, face_y + face_r],
        fill=cool,
        outline=cool_rim,
    )
    _draw_mini_face_features(
        draw, right_cx, face_y, face_r, feature=feature, toward=-1
    )
    _draw_aid_mark(draw, size, grayed=grayed)
    return img


def create_brand_image(size: int = 512, *, grayed: bool = False):
    """AI-vs-AI shield scene with 'Defended by AI' caption (procedural fallback)."""
    if size <= 32:
        return create_tray_glyph(size, grayed=grayed)
    packaged = _packaged_png()
    if packaged is not None and not grayed:
        from PIL import Image

        return Image.open(packaged).convert("RGBA").resize(
            (size, size), Image.Resampling.LANCZOS
        )
    if packaged is not None and grayed:
        from PIL import Image

        img = Image.open(packaged).convert("RGBA").resize(
            (size, size), Image.Resampling.LANCZOS
        )
        gray = img.convert("L").convert("RGBA")
        return Image.blend(img, gray, 0.75)
    return _render_brand_full(size, grayed=grayed)


def create_tray_image(size: int = 64, *, grayed: bool = False):
    """Return a PIL Image suitable for pystray."""
    from PIL import Image

    if size <= 32:
        return create_tray_glyph(size, grayed=grayed)

    packaged = _packaged_png()
    if packaged is not None and not grayed:
        img = Image.open(packaged).convert("RGBA")
        return img.resize((size, size), Image.Resampling.LANCZOS)
    if packaged is not None and grayed:
        img = Image.open(packaged).convert("RGBA").resize(
            (size, size), Image.Resampling.LANCZOS
        )
        gray = img.convert("L").convert("RGBA")
        return Image.blend(img, gray, 0.75)
    return create_brand_image(size, grayed=grayed)


def write_ico(path: str, sizes: tuple[int, ...] = (16, 32, 48, 64, 128, 256)) -> None:
    """Write a multi-size .ico for PyInstaller / installer shortcuts."""
    from PIL import Image

    master = create_tray_image(max(sizes)).convert("RGBA")
    master = master.resize((256, 256), Image.Resampling.LANCZOS)
    master.save(path, format="ICO", sizes=[(s, s) for s in sizes])


def image_as_png_bytes() -> bytes:
    img = create_tray_image(64)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
