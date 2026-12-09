"""Status-window version badge strings."""

from __future__ import annotations

from anti_ai_hacker import __version__
from anti_ai_hacker.ui.build_version import display_version


def test_demo_version_matches_release_tag(monkeypatch) -> None:
    monkeypatch.delenv("ANTI_AI_HACKER_PERSONAL", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_DEMO", raising=False)
    assert display_version(demo_mode=True) == f"v{__version__}-demo-windows"


def test_packaging_env_uses_plain_version(monkeypatch) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_PERSONAL", "1")
    monkeypatch.setenv("ANTI_AI_HACKER_DEMO", "1")
    # Packaging env wins over demo env / demo_mode flag.
    assert display_version(demo_mode=True) == f"v{__version__}"
    assert display_version(demo_mode=False) == f"v{__version__}"
    assert __version__ == "0.1.17"


def test_demo_env_without_packaging(monkeypatch) -> None:
    monkeypatch.delenv("ANTI_AI_HACKER_PERSONAL", raising=False)
    monkeypatch.setenv("ANTI_AI_HACKER_DEMO", "1")
    assert display_version(demo_mode=False) == f"v{__version__}-demo-windows"


def test_default_is_plain_version(monkeypatch) -> None:
    monkeypatch.delenv("ANTI_AI_HACKER_PERSONAL", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_DEMO", raising=False)
    assert display_version() == f"v{__version__}"
