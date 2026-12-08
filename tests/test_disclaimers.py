"""Disclaimer and update-version helper smoke tests."""

from __future__ import annotations

from anti_ai_hacker.ui.app_updater import is_newer, parse_version, preferred_asset_name
from anti_ai_hacker.ui.disclaimers import DISCLAIMER_ITEMS, SYNTHETIC_STATUS_LINE, disclaimer_plain_text


def test_six_required_disclaimer_themes() -> None:
    titles = " ".join(t.lower() for t, _ in DISCLAIMER_ITEMS)
    bodies = disclaimer_plain_text().lower()
    assert len(DISCLAIMER_ITEMS) >= 6
    assert "synthetic" in titles or "synthetic" in bodies
    assert "affiliat" in bodies
    assert "whitelist" in bodies or "legitimate" in bodies
    assert "antivirus" in bodies or "firewall" in bodies
    assert "liability" in bodies
    assert "experimental" in bodies or "educational" in bodies
    assert "synthetic" in SYNTHETIC_STATUS_LINE.lower()
    assert "not yet proven" in SYNTHETIC_STATUS_LINE.lower()


def test_version_compare_and_assets() -> None:
    assert parse_version("v0.1.1-demo-windows") == (0, 1, 1)
    assert is_newer("v0.1.1-demo-windows", "0.1.0")
    assert not is_newer("v0.1.0-demo-windows", "0.1.1")
    assert preferred_asset_name("demo") == "AntiAIHacker-Demo.exe"
    assert preferred_asset_name("personal") == "AntiAIHacker-Personal.exe"
