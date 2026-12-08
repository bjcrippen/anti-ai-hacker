"""Research + update bot smoke tests (synthetic only)."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.bots import paths as bot_paths
from anti_ai_hacker.bots.research_bot import (
    pending_new_patterns,
    run_research_once,
)
from anti_ai_hacker.bots.update_bot import run_update_once
from anti_ai_hacker.bots.x_poster import format_defense_post
from anti_ai_hacker.evaluation import EvaluationLoop


def _isolate(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(bot_paths, "app_data_dir", lambda: tmp_path / "app")
    # Clear module-level helpers that cached nothing; functions call app_data_dir each time.


def test_research_adds_pattern_and_logs(tmp_path: Path, monkeypatch) -> None:
    _isolate(tmp_path, monkeypatch)
    log = bot_paths.research_log_path()
    record = run_research_once(
        proposals_dir=tmp_path / "proposals",
        log_path=log,
    )
    assert record["new_pattern_added"] is True
    assert record["pattern_id"]
    assert log.is_file()
    pending = pending_new_patterns(log)
    assert pending
    # Dynamic pattern appears in evaluation by_pattern keys after load.
    result = EvaluationLoop().run_round(1)
    names = {p.pattern for p in result.metrics.by_pattern}
    assert record["pattern_id"] in names


def test_update_applies_or_reverts(tmp_path: Path, monkeypatch) -> None:
    _isolate(tmp_path, monkeypatch)
    log = bot_paths.research_log_path()
    run_research_once(proposals_dir=tmp_path / "proposals", log_path=log)
    results = run_update_once(research_log=log, update_log=bot_paths.update_log_path())
    assert results
    assert "applied" in results[0]
    assert bot_paths.update_log_path().is_file()
    # Backups directory should exist after apply attempt.
    assert bot_paths.backups_dir().is_dir()
    assert not pending_new_patterns(log)


def test_x_post_sample_text() -> None:
    text = format_defense_post(
        pattern_id="agentic_tool_abuse",
        defense_summary="agentic_tool_abuse_marker",
        before_detection=0.0,
        after_detection=1.0,
    )
    assert "agentic_tool_abuse" in text
    assert "0%" in text and "100%" in text
    assert "payload" not in text.lower()
