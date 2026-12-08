"""Anonymized improvement logging + upload silent-fail tests."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.ui import improvement_log as il


def test_log_eval_and_prompt_are_anonymized(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(il, "app_data_dir", lambda: tmp_path / "app")
    # reset module helpers that use logs_dir via app_data
    monkeypatch.setattr(
        "anti_ai_hacker.bots.paths.app_data_dir", lambda: tmp_path / "app"
    )

    il.log_eval_result(
        total=10,
        blocked=7,
        slipped=1,
        false_positives=0,
        detection_rate=0.9,
        false_positive_rate=0.0,
        by_pattern={"prompt_injection": {"classified": 4, "blocked": 4, "slipped": 0}},
    )
    il.log_allow_prompt(
        choice="allow",
        process_name="C:\\Users\\alice\\evil.exe",
        publisher="Acme Corp",
        score=0.88,
    )
    path = il.improvement_log_path()
    text = path.read_text(encoding="utf-8")
    assert "prompt_injection" in text
    assert "alice" not in text
    assert "evil.exe" not in text
    assert "Acme" not in text
    assert "proc_" in text and "pub_" in text


def test_upload_fails_silently_and_retains_offset(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("ANTI_AI_HACKER_GH_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_TELEMETRY_URL", raising=False)
    monkeypatch.setattr(
        "anti_ai_hacker.bots.paths.app_data_dir", lambda: tmp_path / "app"
    )

    il.log_eval_result(
        total=3,
        blocked=2,
        slipped=0,
        false_positives=0,
        detection_rate=1.0,
        false_positive_rate=0.0,
        by_pattern={},
    )
    before = il.load_telemetry_state()
    offset = int(before.get("pending_offset") or 0)
    result = il.upload_improvement_batch(force=True)
    assert result["ok"] is False
    after = il.load_telemetry_state()
    assert int(after.get("pending_offset") or 0) == offset
    assert il.improvement_log_path().is_file()


def test_pause_skips_upload(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(
        "anti_ai_hacker.bots.paths.app_data_dir", lambda: tmp_path / "app"
    )
    il.set_upload_paused(True)
    result = il.upload_improvement_batch(force=False)
    assert result.get("skipped") is True
