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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--demo",
        action="store_true",
        help="Demo mode: DEMO banner, preloaded events, 7-day trial",
    )
    # Internal packaging flag (hidden from --help).
    mode.add_argument(
        "--personal",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    personal = bool(args.personal or os.environ.get("ANTI_AI_HACKER_PERSONAL") == "1")
    demo = bool(args.demo or os.environ.get("ANTI_AI_HACKER_DEMO") == "1") and not personal
    # Personal never inherits the demo 7-day trial; force non-demo tray.
    demo_mode = bool(demo and not personal)
    flavor = "personal" if personal else ("demo" if demo_mode else "demo")

    # Global single-instance (all flavors): newest packaging version wins.
    # Same-version personal may replace a live demo so an expired demo tray
    # cannot block the private EXE (demo_trial.json is left untouched).
    from anti_ai_hacker.ui.single_instance import ensure_single_instance

    singleton = ensure_single_instance(flavor=flavor)
    if not singleton.ok:
        print(singleton.message, file=sys.stderr)
        return 0

    if personal:
        from anti_ai_hacker.ui.machine_lock import MISMATCH_MESSAGE, check_or_bind

        lock = check_or_bind()
        if not lock.ok:
            _show_lock_failure(lock.message or MISMATCH_MESSAGE)
            return 2

    from anti_ai_hacker.ui.tray_app import main as tray_main

    return tray_main(demo_mode=demo_mode)


def _show_lock_failure(message: str) -> None:
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Anti AI Hacker", message)
        root.destroy()
    except Exception:  # noqa: BLE001
        print(message, file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
