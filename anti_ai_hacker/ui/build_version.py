"""Build display strings for tray UI (no Tk dependency)."""

from __future__ import annotations

import os

from anti_ai_hacker import __version__


def display_version(*, demo_mode: bool = False) -> str:
    """Human-facing build tag for the status window corner."""
    personal = os.environ.get("ANTI_AI_HACKER_PERSONAL") == "1"
    demo = demo_mode or (
        os.environ.get("ANTI_AI_HACKER_DEMO") == "1" and not personal
    )
    if personal:
        return f"v{__version__}-personal"
    if demo:
        return f"v{__version__}-demo-windows"
    return f"v{__version__}"
