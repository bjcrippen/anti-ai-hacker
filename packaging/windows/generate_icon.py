"""Generate packaging/windows/AntiAIHacker.ico from the Defended-by-AI artwork."""

from __future__ import annotations

from pathlib import Path


def main() -> int:
    from PIL import Image

    here = Path(__file__).resolve().parent
    png = here / "defended-by-ai-icon.png"
    ico = here / "AntiAIHacker.ico"
    tray = here / "tray-icon.png"

    if png.is_file():
        img = Image.open(png).convert("RGBA")
        w, h = img.size
        side = min(w, h)
        left, top = (w - side) // 2, (h - side) // 2
        img = img.crop((left, top, left + side, top + side))
    else:
        # Fallback procedural icon if artwork is missing.
        from anti_ai_hacker.ui.icon_factory import create_brand_image

        img = create_brand_image(512)

    master = img.resize((256, 256), Image.Resampling.LANCZOS)
    master.save(
        ico,
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    img.resize((64, 64), Image.Resampling.LANCZOS).save(tray)
    # Keep a normalized PNG source next to the ico.
    img.resize((512, 512), Image.Resampling.LANCZOS).save(png)
    print(f"Wrote {ico} ({ico.stat().st_size} bytes) and {tray}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
