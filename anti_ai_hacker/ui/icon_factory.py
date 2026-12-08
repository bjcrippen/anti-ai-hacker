"""Create a simple tray icon image (Pillow), no external asset required."""

from __future__ import annotations

from io import BytesIO


def create_tray_image(size: int = 64, *, grayed: bool = False):
    """Return a PIL Image suitable for pystray."""
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    # Shield-like mark: dark teal fill, light rim (gray when trial expired).
    margin = size // 10
    fill = (140, 140, 140, 255) if grayed else (20, 90, 90, 255)
    outline = (200, 200, 200, 255) if grayed else (230, 240, 240, 255)
    mark = (220, 220, 220, 255) if grayed else (245, 245, 245, 255)
    draw.ellipse(
        [margin, margin, size - margin, size - margin],
        fill=fill,
        outline=outline,
        width=max(2, size // 16),
    )
    inset = size // 3
    draw.line(
        [(size // 2, inset), (inset, size - inset), (size - inset, size - inset)],
        fill=mark,
        width=max(2, size // 18),
    )
    return img


def write_ico(path: str, sizes: tuple[int, ...] = (16, 32, 48, 64, 256)) -> None:
    """Write a multi-size .ico for PyInstaller / installer shortcuts."""
    from PIL import Image

    images = [create_tray_image(s).convert("RGBA") for s in sizes]
    images[0].save(
        path,
        format="ICO",
        sizes=[(s, s) for s in sizes],
        append_images=images[1:],
    )


def image_as_png_bytes() -> bytes:
    img = create_tray_image(64)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
