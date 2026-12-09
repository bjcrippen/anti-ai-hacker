"""App → bot feedback loop: consent, classify, version sync, local-mirror gate."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.bots import paths as bot_paths
from anti_ai_hacker.bots.feedback_loop import (
    classify_feedback_row,
    evaluate_local_mirror_gate,
    ingest_export_bundle,
    process_pending_feedback,
)
from anti_ai_hacker.ui.miss_consent import save_miss_consent
from anti_ai_hacker.ui.miss_telemetry import (
    export_pending_json,
    pending_miss_telemetry,
    record_error_telemetry,
    record_miss_telemetry,
    record_version_mismatch,
)
from anti_ai_hacker.ui import local_mirror as lm


def _isolate(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    monkeypatch.setenv("ANTI_AI_HACKER_LOCAL_MIRROR", str(tmp_path / "mirror"))
    return tmp_path


def test_classify_labels() -> None:
    assert classify_feedback_row({"label": "version_mismatch"}) == "version_sync_fix"
    assert classify_feedback_row({"label": "error"}) == "error_fix_proposal"
    assert classify_feedback_row({"label": "miss"}) == "miss_research"
    assert classify_feedback_row({"label": "nope"}) == "skipped"


def test_deny_consent_blocks_feedback_processing(
    tmp_path: Path, monkeypatch
) -> None:
    _isolate(tmp_path, monkeypatch)
    save_miss_consent("denied")
    record_version_mismatch(
        detail="pyproject stale",
        expected="0.1.13",
        actual="0.1.11",
    )
    record_error_telemetry(detail="traceback boom crash")
    assert export_pending_json()["count"] == 0
    summary = process_pending_feedback(actions_log=tmp_path / "actions.jsonl")
    assert summary["count"] == 0


def test_version_mismatch_triggers_sync_plan(
    tmp_path: Path, monkeypatch
) -> None:
    _isolate(tmp_path, monkeypatch)
    save_miss_consent("approved")
    event = record_version_mismatch(
        detail="DisplayVersion drift",
        expected="9.9.9",
        actual="1.0.0",
    )
    assert event.severity == "major"
    assert event.research_eligible is True

    # Empty/missing compare evidence → no auto-ship (abstain; needs confirmation).
    summary = process_pending_feedback(
        repo_root=Path(__file__).resolve().parents[1],
        apply_version_sync=False,
        actions_log=tmp_path / "actions.jsonl",
    )
    assert summary["count"] == 1
    action = summary["actions"][0]
    assert action["action"] == "needs_user_confirmation"
    assert action["auto_ship"] is False
    assert action["needs_user_confirmation"] is True
    assert action["local_mirror_gate"]["allowed"] is False
    assert "version_sync" in action["details"]
    assert pending_miss_telemetry() == []


def test_error_writes_proposal(tmp_path: Path, monkeypatch) -> None:
    _isolate(tmp_path, monkeypatch)
    save_miss_consent("approved")
    event = record_error_telemetry(
        detail="unhandled traceback in tray",
        notes="crash on startup",
    )
    assert event.severity == "major"
    proposals = tmp_path / "proposals"
    summary = process_pending_feedback(
        proposals_dir=proposals,
        actions_log=tmp_path / "actions.jsonl",
    )
    assert summary["count"] == 1
    action = summary["actions"][0]
    if action["action"] == "error_fix_proposal":
        prop = Path(action["details"]["proposal_path"])
        assert prop.is_file()
        payload = json.loads(prop.read_text(encoding="utf-8"))
        assert payload["kind"] == "error_fix_proposal"
        assert payload["event_id"] == event.event_id


def test_local_mirror_gate_blocks_without_approval(
    tmp_path: Path, monkeypatch
) -> None:
    _isolate(tmp_path, monkeypatch)
    # Seed authority with a pending remote alteration.
    doc = lm.load_authority()
    doc["pending_remote_approval"] = {
        "ref": "main",
        "paths": ["pyproject.toml"],
        "detected_at": "2026-12-08T00:00:00Z",
    }
    doc["last_compare"] = {
        "at": "2026-12-08T00:00:00Z",
        "ok": False,
        "ref": "main",
        "match_count": 0,
        "unauthorized_count": 1,
        "evidence": "diverged",
        "message": "differ",
    }
    lm.save_authority(doc)

    gate = evaluate_local_mirror_gate(user_approved_remote=False)
    assert gate["allowed"] is False
    assert gate["needs_user_confirmation"] is True
    assert gate["blocked_by_compare"] is True

    gate_ok = evaluate_local_mirror_gate(user_approved_remote=True)
    assert gate_ok["allowed"] is True

    save_miss_consent("approved")
    record_miss_telemetry(label="miss", detail="quiet gap")
    summary = process_pending_feedback(
        user_approved_remote=False,
        actions_log=tmp_path / "actions.jsonl",
    )
    assert summary["needs_user_confirmation_count"] == 1
    assert summary["actions"][0]["action"] == "needs_user_confirmation"
    assert summary["actions"][0]["auto_ship"] is False


def test_local_mirror_gate_missing_compare_abstains(
    tmp_path: Path, monkeypatch
) -> None:
    _isolate(tmp_path, monkeypatch)
    gate = evaluate_local_mirror_gate(user_approved_remote=False)
    assert gate["allowed"] is False
    assert gate["needs_user_confirmation"] is True
    assert gate["blocked_by_compare"] is False
    assert gate["compare_evidence"] == "missing_or_inconclusive"


def test_local_mirror_gate_positive_compare_allows(
    tmp_path: Path, monkeypatch
) -> None:
    _isolate(tmp_path, monkeypatch)
    doc = lm.load_authority()
    doc["last_compare"] = {
        "at": "2026-12-08T00:00:00Z",
        "ok": True,
        "ref": "main",
        "match_count": 12,
        "unauthorized_count": 0,
        "evidence": "positive_ok",
        "message": "matches",
    }
    lm.save_authority(doc)
    gate = evaluate_local_mirror_gate(user_approved_remote=False)
    assert gate["allowed"] is True
    assert gate["compare_evidence"] == "positive_ok"


def test_ingest_export_bundle_respects_consent(tmp_path: Path, monkeypatch) -> None:
    _isolate(tmp_path, monkeypatch)
    bundle = {
        "research_consent": False,
        "events": [
            {
                "event_id": "abc",
                "label": "error",
                "severity": "minor",
                "build_track": "daily_5pm",
                "research_eligible": True,
                "detail": "x",
            }
        ],
    }
    out = ingest_export_bundle(bundle, actions_log=tmp_path / "a.jsonl")
    assert out["skipped"] is True
    assert out["count"] == 0


def test_export_includes_by_label(tmp_path: Path, monkeypatch) -> None:
    _isolate(tmp_path, monkeypatch)
    save_miss_consent("approved")
    record_error_telemetry(detail="minor hiccup")
    record_version_mismatch(detail="pin drift", expected="1", actual="2")
    bundle = export_pending_json()
    assert bundle["network_upload"] is False
    assert bundle["by_label"]["error"] == 1
    assert bundle["by_label"]["version_mismatch"] == 1
    assert bot_paths.feedback_actions_path().name == "feedback_actions.jsonl"
