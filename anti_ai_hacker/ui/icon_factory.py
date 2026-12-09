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


def create_tray_glyph(size: int = 32, *, grayed: bool = False):
    """
    High-clarity tray glyph for 16/32: shield + two face circles.

    Keeps warm (left) / cool (right) face cues as smaller, muted circles so
    the AI-vs-AI pairing stays recognizable at 16/32 without dominating the
    shield. Omits caption and fine circuit detail. Shield fill matches Status
    accent ``#0f766e``.
    """
    from PIL import Image, ImageDraw

    # Transparent bg reads cleanly on light and dark taskbars.
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    margin = max(1, size // 10)
    cx = size // 2
    top = margin
    bottom = size - margin
    left = margin
    right = size - margin
    mid_y = top + int((bottom - top) * 0.28)
    shield = [
        (cx, top),
        (right, mid_y),
        (right - max(1, size // 16), int(top + (bottom - top) * 0.62)),
        (cx, bottom),
        (left + max(1, size // 16), int(top + (bottom - top) * 0.62)),
        (left, mid_y),
    ]
    fill = (110, 120, 125, 255) if grayed else (15, 118, 110, 255)  # #0f766e
    outline = (200, 200, 200, 255) if grayed else (236, 253, 245, 255)  # #ecfdf5
    draw.polygon(shield, fill=fill, outline=outline)

    # Face nodes — warm left / cool right, muted toward the teal shield so
    # they cue identity without dominating at 16/32. No bright face outline.
    face_r = max(2, size // 7)
    face_y = top + int((bottom - top) * 0.42)
    left_cx = cx - max(face_r + 1, size // 4)
    right_cx = cx + max(face_r + 1, size // 4)
    # Soft amber / soft blue-teal (lower chroma than brand art).
    warm = (125, 125, 125, 255) if grayed else (130, 125, 95, 255)
    cool = (135, 135, 135, 255) if grayed else (55, 130, 140, 255)
    # Warm stays fill-only (muted). Cool gets a thin brand-style rim so it
    # still reads at 16/32 without becoming heavy.
    cool_rim = (180, 180, 180, 255) if grayed else (180, 220, 225, 255)
    draw.ellipse(
        [left_cx - face_r, face_y - face_r, left_cx + face_r, face_y + face_r],
        fill=warm,
    )
    draw.ellipse(
        [right_cx - face_r, face_y - face_r, right_cx + face_r, face_y + face_r],
        fill=cool,
        outline=cool_rim,
    )
    # No center divider — shield teal fill remains continuous between faces.
    return img


def create_brand_image(size: int = 512, *, grayed: bool = False):
    """AI-vs-AI shield scene with 'Defended by AI' caption (procedural fallback)."""
    from PIL import Image, ImageDraw, ImageFont

    if size <= 32:
        return create_tray_glyph(size, grayed=grayed)

    img = Image.new("RGBA", (size, size), (24, 28, 32, 255))
    draw = ImageDraw.Draw(img)
    # Background vignette blocks
    draw.rectangle([0, 0, size, size], fill=(24, 28, 32, 255))

    # Shield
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
    fill = (110, 120, 125, 255) if grayed else (15, 118, 110, 255)
    outline = (180, 180, 180, 255) if grayed else (220, 235, 230, 255)
    draw.polygon(shield, fill=fill, outline=outline)
    # Circuit dots
    dot = (200, 200, 200, 255) if grayed else (180, 240, 230, 255)
    for dx, dy in [(-0.12, -0.05), (0.12, -0.05), (0, 0.08), (-0.08, 0.16), (0.08, 0.16)]:
        x, y = cx + int(sw * dx), cy + int(sh * dy)
        r = max(2, size // 80)
        draw.ellipse([x - r, y - r, x + r, y + r], fill=dot)

    # Two AI nodes facing each other
    warm = (140, 140, 140, 255) if grayed else (210, 140, 60, 255)
    cool = (150, 150, 150, 255) if grayed else (70, 160, 190, 255)
    r = max(6, size // 18)
    draw.ellipse([cx - sw // 3 - r, cy - r, cx - sw // 3 + r, cy + r], fill=warm)
    draw.ellipse([cx + sw // 3 - r, cy - r, cx + sw // 3 + r, cy + r], fill=cool)
    # Barrier line
    draw.line([(cx, cy - sh // 4), (cx, cy + sh // 5)], fill=outline, width=max(2, size // 90))

    # Caption (large sizes only)
    caption = "Defended by AI"
    try:
        font = ImageFont.truetype("DejaVuSans-Bold.ttf", max(12, size // 14))
    except OSError:
        font = ImageFont.load_default()
    bbox = draw.textbbox((0, 0), caption, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    tx, ty = (size - tw) // 2, int(size * 0.86)
    draw.text((tx, ty), caption, fill=(240, 240, 240, 255) if not grayed else (200, 200, 200, 255), font=font)
    return img


def create_tray_image(size: int = 64, *, grayed: bool = False):
    """Return a PIL Image suitable for pystray."""
    from PIL import Image

    # Small tray sizes: simplified glyph beats downscaled artwork.
    if size <= 32:
        return create_tray_glyph(size, grayed=grayed)

    packaged = _packaged_png()
    if packaged is not None and not grayed:
        img = Image.open(packaged).convert("RGBA")
        return img.resize((size, size), Image.Resampling.LANCZOS)
    if packaged is not None and grayed:
        img = Image.open(packaged).convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)
        # Desaturate for expired trial.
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
