"""Miss / FP / FN telemetry: local JSONL, consent gate, major/minor."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.bots.paths import miss_telemetry_path
from anti_ai_hacker.ui.miss_consent import (
    CONSENT_PROMPT_TEXT,
    is_miss_research_consented,
    load_miss_consent,
    save_miss_consent,
)
from anti_ai_hacker.ui.miss_telemetry import (
    classify_miss_severity,
    export_pending_json,
    format_build_track_for_ui,
    mark_miss_processed,
    pending_miss_telemetry,
    record_miss_telemetry,
)
from anti_ai_hacker.ui.status_store import StatusStore


def test_consent_prompt_frames_reactionary_status_and_install_time() -> None:
    """First-run consent must teach watch/reactionary posture + one-time gate."""
    text = CONSENT_PROMPT_TEXT
    assert "reactionary" in text.lower()
    assert "AI/agent processes" in text
    assert "sensitive dirs" in text
    assert "local AI ports" in text
    assert "never silent remediation" in text
    assert "2 PM Pacific" in text
    assert "Denying does NOT block install" in text
    assert "install-time consent" in text.lower()
    assert "no per-miss prompts" in text.lower()
    assert "no auto-remediation" not in text.lower()
    assert "detection only" not in text.lower()


def test_miss_telemetry_path_under_app_data(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    path = miss_telemetry_path()
    assert path.name == "miss_telemetry.jsonl"
    assert path.parent.name == "logs"
    assert str(tmp_path) in str(path)


def test_deny_consent_non_blocking_local_only(tmp_path: Path, monkeypatch) -> None:
    """Deny blocks research export only — recording still works."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    status = save_miss_consent("denied")
    assert status.decided is True
    assert status.approved is False
    assert is_miss_research_consented() is False

    event = record_miss_telemetry(
        label="miss",
        detail="something quiet",
        notes="still logged locally",
    )
    assert event.research_eligible is False
    assert miss_telemetry_path().is_file()
    assert pending_miss_telemetry() == []
    assert export_pending_json()["count"] == 0
    # All rows still readable locally.
    assert len(pending_miss_telemetry(research_eligible_only=False)) == 1


def test_approve_consent_makes_rows_research_eligible(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    save_miss_consent("approved")
    assert is_miss_research_consented() is True
    event = record_miss_telemetry(
        label="false_positive",
        detail="suspicious AI/agent process match 'ollama': ollama serve",
        source="ollama",
        event_kind="live_process",
        category="process",
        notes="my local lab model",
    )
    assert event.severity == "minor"
    assert event.build_track == "daily_5pm"
    assert event.research_eligible is True
    rows = pending_miss_telemetry()
    assert len(rows) == 1
    assert rows[0]["research_eligible"] is True


def test_undecided_consent_not_research_eligible(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert load_miss_consent().decided is False
    event = record_miss_telemetry(label="miss", detail="no consent yet")
    assert event.research_eligible is False
    assert pending_miss_telemetry() == []


def test_malicious_agent_false_positive_is_major(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    save_miss_consent("approved")
    event = record_miss_telemetry(
        label="false_positive",
        detail="process cmdline references malicious_agent host evil.example",
        source="evil.example",
        event_kind="live_network",
        notes="",
    )
    assert event.severity == "major"
    assert event.build_track == "immediate_out_of_cycle"
    assert "false_positive_on_high_severity_rule" in event.severity_reasons or any(
        "malicious" in r for r in event.severity_reasons
    )


def test_miss_with_critical_notes_is_major(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    save_miss_consent("approved")
    event = record_miss_telemetry(
        label="miss",
        detail="credential theft via unknown agent",
        notes="critical compromise of .ssh keys",
    )
    assert event.severity == "major"
    assert event.build_track == "immediate_out_of_cycle"


def test_user_severity_override(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    save_miss_consent("approved")
    event = record_miss_telemetry(
        label="miss",
        detail="benign sounding miss",
        user_severity="major",
    )
    assert event.severity == "major"
    assert event.severity_reasons == ("user_override",)


def test_classify_exposure_language_major() -> None:
    severity, reasons = classify_miss_severity(
        label="false_negative",
        detail="listening on AI-tooling port 11434 non-loopback 0.0.0.0",
        source="11434",
    )
    assert severity == "major"
    assert "widespread_network_exposure" in reasons


def test_mark_processed_and_export(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    save_miss_consent("approved")
    first = record_miss_telemetry(label="miss", detail="something quiet")
    second = record_miss_telemetry(
        label="miss",
        detail="artex webshell not seen",
        notes="severe",
    )
    assert second.severity == "major"
    assert mark_miss_processed(first.event_id) is True
    pending = pending_miss_telemetry()
    assert len(pending) == 1
    assert pending[0]["event_id"] == second.event_id
    majors = pending_miss_telemetry(severity="major")
    assert len(majors) == 1
    bundle = export_pending_json()
    assert bundle["count"] == 1
    assert bundle["research_consent"] is True
    path = miss_telemetry_path()
    assert path.is_file()
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    assert json.loads(lines[0])["processed_by_research"] is True


def test_status_store_event_ids_and_miss_counter() -> None:
    store = StatusStore()
    eid = store.record_live_hit(
        category="process", detail="ollama running", source="ollama"
    )
    assert eid
    found = store.find_event(eid)
    assert found is not None
    assert found.event_id == eid
    store.note_miss_report()
    assert store.snapshot().miss_report_count == 1


def test_format_build_track_for_ui_maps_legacy_token() -> None:
    assert format_build_track_for_ui("daily_5pm") == "daily 2 PM Pacific"
    assert format_build_track_for_ui("daily_2pm") == "daily 2 PM Pacific"
    assert format_build_track_for_ui("immediate_out_of_cycle") == "out-of-cycle"
    assert format_build_track_for_ui("") == "unknown track"
