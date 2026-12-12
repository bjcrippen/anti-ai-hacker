"""First frozen-launch Status orientation after Setup / portable install."""

from __future__ import annotations

from pathlib import Path

import anti_ai_hacker.ui.guided_setup as guided_setup


def test_should_open_status_false_when_not_frozen(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(guided_setup.sys, "frozen", False, raising=False)
    assert guided_setup.should_open_status_on_launch() is False


def test_should_open_status_once_for_frozen(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(guided_setup.sys, "frozen", True, raising=False)
    assert guided_setup.should_open_status_on_launch() is True
    guided_setup.mark_status_opened()
    flag = tmp_path / "AntiAIHacker" / "guided_setup.json"
    assert flag.is_file()
    assert guided_setup.should_open_status_on_launch() is False


def test_tray_wires_guided_status_open() -> None:
    tray = (
        Path(__file__).resolve().parents[1]
        / "anti_ai_hacker"
        / "ui"
        / "tray_app.py"
    ).read_text(encoding="utf-8")
    assert "should_open_status_on_launch" in tray
    assert "mark_status_opened" in tray
    assert "aah-guided-status" in tray
