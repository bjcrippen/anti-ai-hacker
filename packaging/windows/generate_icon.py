"""Generate packaging/windows/AntiAIHacker.ico for PyInstaller and shortcuts."""

from __future__ import annotations

from pathlib import Path


def main() -> int:
    from anti_ai_hacker.ui.icon_factory import write_ico

    out = Path(__file__).resolve().parent / "AntiAIHacker.ico"
    write_ico(str(out))
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
