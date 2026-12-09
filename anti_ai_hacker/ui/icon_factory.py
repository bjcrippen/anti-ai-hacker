"""Create tray / brand icons (Pillow). Prefers packaged Defended-by-AI artwork."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path


# Face crops as fractions of the packaged / full brand art (512-class square).
# Left = warm circuit profile facing right; right = cool circuit profile facing left.
# Inset from the shield rim so the patch is mostly the circuit profile.
_LEFT_FACE_FRAC = (125 / 512, 160 / 512, 215 / 512, 265 / 512)
_RIGHT_FACE_FRAC = (295 / 512, 160 / 512, 385 / 512, 265 / 512)

# Caption colors from packaged “Defended by AI” mark.
_CAPTION_WHITE = (255, 255, 255, 255)
_CAPTION_TEAL = (27, 165, 168, 255)
_TEAL_RIM = (15, 118, 110, 255)
# Concept B visor bars (warm left / cool right) — intentional, not face speckles.
_WARM_VISOR = (196, 126, 43, 255)
_COOL_VISOR = (27, 165, 168, 255)
_GLOW_FILL = (40, 200, 205, 90)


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


def _load_source_rgba(*, grayed: bool = False):
    """Packaged Defended-by-AI PNG, else procedural brand art."""
    from PIL import Image

    packaged = _packaged_png()
    if packaged is not None:
        src = Image.open(packaged).convert("RGBA")
    else:
        src = _render_brand_full(512, grayed=False)
    if grayed:
        gray = src.convert("L").convert("RGBA")
        src = Image.blend(src, gray, 0.75)
    return src


def _source_icon_scaled(size: int, *, grayed: bool = False):
    """
    Direct LANCZOS small-scale of the packaged source icon (preferred),
    else full procedural brand art. Preserves shield color/shading.

    Crops away the large-icon caption band before scaling so the tray does
    not inherit a blurred ``Defended by AI`` smear.
    """
    from PIL import Image

    src = _load_source_rgba(grayed=grayed)
    # Keep shield / faces; drop caption strip (~bottom 22%).
    w, h = src.size
    shield = src.crop((0, 0, w, int(h * 0.78)))
    canvas = Image.new("RGBA", (w, w), (24, 28, 32, 255))
    # Center cropped shield in a square matching source aspect for scale.
    oy = max(0, (w - shield.size[1]) // 2 - int(w * 0.04))
    canvas.paste(shield, (0, oy), shield)
    return canvas.resize((size, size), Image.Resampling.LANCZOS)


def _face_crops_from_source(*, grayed: bool = False):
    """
    High-res warm/cool face patches from the large brand art.

    Returns (left_face, right_face) already oriented toward each other —
    left profile faces right, right profile faces left.
    """
    src = _load_source_rgba(grayed=grayed)
    w, h = src.size

    def _box(frac: tuple[float, float, float, float]) -> tuple[int, int, int, int]:
        x0, y0, x1, y1 = frac
        return (
            int(x0 * w),
            int(y0 * h),
            int(x1 * w),
            int(y1 * h),
        )

    return src.crop(_box(_LEFT_FACE_FRAC)), src.crop(_box(_RIGHT_FACE_FRAC))


def _prepare_face_patch(face, face_size: int):
    """
    Shrink a source face crop for 16/32 without sparkly circuit speckles.

    NEAREST keeps warm/cool identity as a true shrunk copy of the large-icon
    faces; brightness is eased and extreme luminances are soft-capped so
    single-pixel circuit nodes do not dominate the mid/face area.
    """
    from PIL import Image, ImageEnhance

    if face_size < 2:
        face_size = 2
    rgb = face.convert("RGB")
    # No contrast boost — that turned circuit nodes into bright speckles.
    rgb = ImageEnhance.Brightness(rgb).enhance(0.90)
    rgba = rgb.convert("RGBA")
    resample = (
        Image.Resampling.NEAREST
        if face_size <= 24
        else Image.Resampling.LANCZOS
    )
    scaled = rgba.resize((face_size, face_size), resample)
    px = scaled.load()
    for y in range(face_size):
        for x in range(face_size):
            r, g, b, a = px[x, y]
            lum = 0.299 * r + 0.587 * g + 0.114 * b
            if lum > 190:
                scale = 150.0 / lum
                px[x, y] = (int(r * scale), int(g * scale), int(b * scale), a)
            elif lum > 150:
                scale = 0.78
                px[x, y] = (int(r * scale), int(g * scale), int(b * scale), a)
    return scaled


def _soft_shield_glow(size: int):
    """Concept A: soft teal aura under the shaded shield."""
    from PIL import Image, ImageDraw, ImageFilter

    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    pad = max(1, size // 16)
    ImageDraw.Draw(glow).ellipse(
        [pad, pad // 2, size - 1 - pad, int(size * 0.78)],
        fill=_GLOW_FILL,
    )
    return glow.filter(ImageFilter.GaussianBlur(radius=max(1, size // 10)))


def _paste_shrunk_face(
    img,
    face,
    *,
    cx: int,
    cy: int,
    face_size: int,
    rim: tuple[int, int, int, int] | None = None,
) -> None:
    """Shrink a source face crop and paste it centered at (cx, cy)."""
    from PIL import Image, ImageDraw

    scaled = _prepare_face_patch(face, face_size)
    # Soft circular matte so the paste reads as a face patch, not a square stamp.
    # Content is still the original face art — not a geometric flat circle.
    mask = Image.new("L", (face_size, face_size), 0)
    ImageDraw.Draw(mask).ellipse([0, 0, face_size - 1, face_size - 1], fill=255)
    # Mute upper-face circuit nodes so source art never reads as eyes;
    # the only facial accent is the later narrow visor stroke.
    px = scaled.load()
    eye_y0 = max(0, face_size // 5)
    eye_y1 = max(eye_y0 + 1, face_size // 2)
    for y in range(eye_y0, eye_y1):
        for x in range(face_size):
            r, g, b, a = px[x, y]
            if a < 200:
                continue
            lum = 0.299 * r + 0.587 * g + 0.114 * b
            if lum > 70:
                px[x, y] = (int(r * 0.35), int(g * 0.35), int(b * 0.35), a)
    x0 = cx - face_size // 2
    y0 = cy - face_size // 2
    img.paste(scaled, (x0, y0), mask)
    if rim is not None:
        draw = ImageDraw.Draw(img)
        r = face_size // 2
        draw.ellipse(
            [cx - r, cy - r, cx + r - 1, cy + r - 1],
            outline=rim,
        )


def _draw_face_visor(
    draw: object,
    *,
    cx: int,
    cy: int,
    face_size: int,
    fill: tuple[int, int, int, int],
    toward: int,
) -> None:
    """
    Concept B visor only: narrow horizontal bar, biased toward center.

    No eyes / pupils / facial feature dots — visor stroke alone.
    """
    bias = max(1, face_size // 5) * (1 if toward >= 0 else -1)
    vy = cy - max(1, face_size // 5)
    # Narrower than the first A+B pass (was face_size // 3).
    half = max(1, face_size // 5)
    fx = cx + bias
    if face_size <= 4:
        draw.point([(fx, vy)], fill=fill)  # type: ignore[attr-defined]
        return
    draw.line(  # type: ignore[attr-defined]
        [(fx - half, vy), (fx + half, vy)],
        fill=fill,
        width=1,
    )


def _draw_dai_mark(
    draw: object,
    size: int,
    *,
    grayed: bool = False,
) -> None:
    """
    Crisp legible DAI label for 16/32 (replaces blurred caption).

    Colors match packaged “Defended by AI”: D in caption white, AI in caption teal.
    """
    from PIL import ImageFont

    white = (200, 200, 200, 255) if grayed else _CAPTION_WHITE
    teal = (170, 170, 170, 255) if grayed else _CAPTION_TEAL
    font_size = 5 if size <= 16 else 9
    try:
        font = ImageFont.truetype("DejaVuSans-Bold.ttf", font_size)
    except OSError:
        try:
            font = ImageFont.truetype("DejaVuSans.ttf", font_size)
        except OSError:
            font = ImageFont.load_default()

    letters = (("D", white), ("A", teal), ("I", teal))
    widths: list[int] = []
    height = 0
    for ch, _fill in letters:
        bbox = draw.textbbox((0, 0), ch, font=font)  # type: ignore[attr-defined]
        widths.append(bbox[2] - bbox[0])
        height = max(height, bbox[3] - bbox[1])
    total_w = sum(widths)
    x = (size - total_w) // 2
    y = size - height - max(1, size // 16)
    # Clear any residual smear under the mark.
    draw.rectangle(  # type: ignore[attr-defined]
        [0, max(0, y - 1), size, size],
        fill=(24, 28, 32, 255),
    )
    for (ch, fill), tw in zip(letters, widths):
        draw.text((x, y), ch, fill=fill, font=font)  # type: ignore[attr-defined]
        x += tw


def create_tray_glyph(size: int = 32, *, grayed: bool = False):
    """
    16/32 tray: Concept A soft glow + muted original faces + Concept B visors + DAI.

    Shield/shading from LANCZOS downscale of packaged (or full brand) art
    with caption cropped out. Soft teal aura (A) sits under the shield.
    Faces are shrunk copies of the large-icon warm/cool profiles (facing each
    other) with muted speckles; each face gets a **narrow** center-biased visor
    bar only (B) — warm left (pulled back), cool right — **no eyes**. Cool face
    keeps a teal rim. Crisp ``DAI`` uses Defended-by-AI caption colors.
    """
    from PIL import Image, ImageDraw

    shield = _source_icon_scaled(size, grayed=grayed)
    if grayed:
        img = shield
    else:
        under = Image.new("RGBA", (size, size), (24, 28, 32, 255))
        under = Image.alpha_composite(under, _soft_shield_glow(size))
        img = Image.alpha_composite(under, shield)

    left_face, right_face = _face_crops_from_source(grayed=grayed)

    cx = size // 2
    # Slightly smaller faces; wider gap — warm (left) pulled back from center.
    face_size = max(4, int(size * 0.34))
    face_y = int(size * 0.38)
    gap = max(face_size // 2 + 2, size // 4)
    left_pull = max(1, size // 16)
    left_cx = cx - gap - left_pull
    right_cx = cx + gap

    rim = None if grayed else _TEAL_RIM
    _paste_shrunk_face(
        img, left_face, cx=left_cx, cy=face_y, face_size=face_size, rim=None
    )
    _paste_shrunk_face(
        img, right_face, cx=right_cx, cy=face_y, face_size=face_size, rim=rim
    )

    draw = ImageDraw.Draw(img)
    warm_visor = (150, 150, 150, 255) if grayed else _WARM_VISOR
    cool_visor = (160, 160, 160, 255) if grayed else _COOL_VISOR
    _draw_face_visor(
        draw,
        cx=left_cx,
        cy=face_y,
        face_size=face_size,
        fill=warm_visor,
        toward=1,
    )
    _draw_face_visor(
        draw,
        cx=right_cx,
        cy=face_y,
        face_size=face_size,
        fill=cool_visor,
        toward=-1,
    )
    _draw_dai_mark(draw, size, grayed=grayed)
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
