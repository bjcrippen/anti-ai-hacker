"""Build display strings for tray UI (no Tk dependency)."""

from __future__ import annotations

import os

from anti_ai_hacker import __version__


def display_version(*, demo_mode: bool = False) -> str:
    """Human-facing build tag for the status window corner.

    Demo builds match the public release tag (``vX.Y.Z-demo-windows``).
    Non-demo / packaging builds show the package version only (``vX.Y.Z``)
    so the UI does not advertise a separate edition.
    """
    packaging = os.environ.get("ANTI_AI_HACKER_PERSONAL") == "1"
    if packaging:
        return f"v{__version__}"
    demo = demo_mode or os.environ.get("ANTI_AI_HACKER_DEMO") == "1"
    if demo:
        return f"v{__version__}-demo-windows"
    return f"v{__version__}"
