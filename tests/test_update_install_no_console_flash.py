"""Static guards: update-install helpers must not flash a console window.

After PR #54 (updater progress), confirm→install runs prepare_for_update_install
then arms ``_apply_update.cmd`` before tray self-exit. Post-relaunch first-boot
may call Defender exclusion PowerShell. GUI (console=False) EXEs flash a visible
console for every subprocess without CREATE_NO_WINDOW; that flash-close is
normal process exit, not Defender killing the helper.

These tests lock the hide-window pattern. They do not execute Windows helpers.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_apply_update_launches_hidden_cmd() -> None:
    source = _read("anti_ai_hacker/ui/app_updater.py")
    assert "os.spawnl" not in source
    assert "CREATE_NO_WINDOW" in source
    assert "subprocess.Popen" in source
    assert "_apply_update.cmd" in source
    # Copy must log + check errorlevel (not swallow with lone >nul).
    assert "_apply_update.log" in source
    assert "COPY_FAILED" in source
    assert "if errorlevel 1" in source


def test_update_shutdown_hides_tasklist_taskkill() -> None:
    source = _read("anti_ai_hacker/ui/update_shutdown.py")
    assert 'getattr(subprocess, "CREATE_NO_WINDOW", 0)' in source
    assert source.count("creationflags=_NO_WINDOW") >= 3
    assert '"tasklist"' in source or "tasklist" in source
    assert '"taskkill"' in source or "taskkill" in source


def test_defender_exclusion_powershell_hidden() -> None:
    source = _read("anti_ai_hacker/ui/defender_exclusion.py")
    assert 'getattr(subprocess, "CREATE_NO_WINDOW", 0)' in source
    assert "creationflags=_NO_WINDOW" in source
    assert '"-WindowStyle"' in source
    assert '"Hidden"' in source
