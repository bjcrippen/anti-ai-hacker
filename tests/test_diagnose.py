"""Check Connection / diagnose buffer-path tests."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.ui.diagnose import (
    DiagnoseOutcome,
    apply_always_allow,
    diagnose_app,
)


def test_trusted_app_is_allowed(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    result = diagnose_app("explorer.exe", "Microsoft Corporation")
    assert result.outcome == DiagnoseOutcome.ALLOWED_TRUSTED
    assert "Allowed" in result.plain
    assert not result.can_whitelist


def test_unknown_suspicious_is_blocked_or_flagged(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    result = diagnose_app("totally_unknown_tool.exe")
    assert result.outcome in (DiagnoseOutcome.BLOCKED, DiagnoseOutcome.FLAGGED)
    assert result.can_whitelist
    assert "Allowed" not in result.plain.split("—")[0] or result.outcome != DiagnoseOutcome.ALLOWED_TRUSTED


def test_always_allow_then_trusted(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert diagnose_app("customdiag.exe").outcome != DiagnoseOutcome.ALLOWED_TRUSTED
    apply_always_allow("customdiag.exe")
    again = diagnose_app("customdiag.exe")
    assert again.outcome == DiagnoseOutcome.ALLOWED_TRUSTED
