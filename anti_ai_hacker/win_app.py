"""
Windows tray entry point for frozen builds and `python -m anti_ai_hacker.win_app`.

Packaging/UI only — does not alter defender detection logic.

Usage:
  python -m anti_ai_hacker.win_app
  python -m anti_ai_hacker.win_app --demo
"""

from __future__ import annotations

import argparse
import os
import sys


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="anti-ai-hacker-tray",
        description="Anti AI Hacker system-tray UI (Windows packaging).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Demo mode: synthetic traffic only, DEMO banner, preloaded events",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Frozen demo builds can also set ANTI_AI_HACKER_DEMO=1 at build/install time.
    demo = bool(args.demo or os.environ.get("ANTI_AI_HACKER_DEMO") == "1")
    from anti_ai_hacker.ui.tray_app import main as tray_main

    return tray_main(demo_mode=demo)


if __name__ == "__main__":
    raise SystemExit(main())
