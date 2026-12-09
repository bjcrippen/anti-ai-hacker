"""Miss Telemetry Triage Bot: export → research queue (no silent merges)."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.bots import paths as bot_paths
from anti_ai_hacker.bots.feedback_loop import process_pending_feedback
from anti_ai_hacker.bots.miss_triage import (
    enqueue_miss_row,
    mark_queue_status,
    pending_research_queue,
    pipeline_for_severity,
    suggest_implement_later,
    triage_export_bundle,
    triage_inbox,
    triage_pending_telemetry,
)
from anti_ai_hacker.ui import local_mirror as lm
from anti_ai_hacker.ui.miss_consent import save_miss_consent
from anti_ai_hacker.ui.miss_telemetry import record_miss_telemetry


def _isolate(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    monkeypatch.setenv("ANTI_AI_HACKER_LOCAL_MIRROR", str(tmp_path / "mirror"))


def _seed_positive_mirror_compare() -> None:
    """Main requires positive last_compare evidence before auto-ship."""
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


def test_pipeline_and_implement_later_tags() -> None:
    assert pipeline_for_severity("major") == "immediate_out_of_cycle"
    assert pipeline_for_severity("minor") == "daily_2pm_pacific"
    assert "detection_list_addition" in suggest_implement_later(
        {"label": "miss", "detail": "artex webshell gap"}
    )
    assert "patterns_folder_entry" in suggest_implement_later(
        {"label": "false_negative", "detail": "missing signature ioc"}
    )
    tags = suggest_implement_later(
        {"label": "false_positive", "detail": "benign inventory noise"}
    )
    assert "detection_list_addition" in tags


def test_triage_pending_enqueues_major_and_minor(
    tmp_path: Path, monkeypatch
) -> None:
    _isolate(tmp_path, monkeypatch)
    save_miss_consent("approved")
    major = record_miss_telemetry(
        label="miss",
        detail="malicious_agent ARTEX webshell on host",
        source="evil.exe",
        notes="critical compromise",
    )
    minor = record_miss_telemetry(
        label="false_positive",
        detail="quiet inventory flicker",
        source="helper",
    )
    assert major.severity == "major"
    assert minor.severity == "minor"

    notes = tmp_path / "notes"
    summary = triage_pending_telemetry(
        queue_path=tmp_path / "queue.jsonl",
        notes_dir=notes,
    )
    assert summary["enqueued_count"] == 2
    assert summary["major_count"] == 1
    assert summary["minor_count"] == 1
    assert summary["silent_product_merge"] is False
    assert summary["network_upload"] is False

    pending = pending_research_queue(tmp_path / "queue.jsonl")
    assert len(pending) == 2
    by_id = {row["event_id"]: row for row in pending}
    assert by_id[major.event_id]["pipeline"] == "immediate_out_of_cycle"
    assert by_id[minor.event_id]["pipeline"] == "daily_2pm_pacific"
    assert (notes / f"miss-research-{major.event_id}.json").is_file()

    # Idempotent — second pass does not duplicate.
    again = triage_pending_telemetry(
        queue_path=tmp_path / "queue.jsonl",
        notes_dir=notes,
    )
    assert again["enqueued_count"] == 0
    assert len(pending_research_queue(tmp_path / "queue.jsonl")) == 2


def test_deny_consent_skips_triage(tmp_path: Path, monkeypatch) -> None:
    _isolate(tmp_path, monkeypatch)
    save_miss_consent("denied")
    record_miss_telemetry(label="miss", detail="should stay local")
    summary = triage_pending_telemetry(queue_path=tmp_path / "q.jsonl")
    assert summary["enqueued_count"] == 0
    assert summary["input_count"] == 0


def test_export_bundle_and_inbox_paths(tmp_path: Path, monkeypatch) -> None:
    _isolate(tmp_path, monkeypatch)
    queue = tmp_path / "queue.jsonl"
    notes = tmp_path / "notes"
    bundle = {
        "research_consent": True,
        "count": 1,
        "events": [
            {
                "event_id": "export1",
                "label": "miss",
                "severity": "major",
                "build_track": "immediate_out_of_cycle",
                "research_eligible": True,
                "detail": "promptsteal FN",
                "source": "x",
                "notes": "",
                "category": "process",
                "event_kind": "live_process",
                "app_version": "0.1.23",
                "severity_reasons": ["offensive_framework_or_malware_family"],
            },
            {
                "event_id": "err1",
                "label": "error",
                "severity": "minor",
                "build_track": "daily_5pm",
                "research_eligible": True,
                "detail": "not a miss",
            },
        ],
    }
    out = triage_export_bundle(bundle, queue_path=queue, notes_dir=notes)
    assert out["enqueued_count"] == 1
    assert out["results"][0]["event_id"] == "export1"

    denied = triage_export_bundle(
        {"research_consent": False, "events": bundle["events"]},
        queue_path=queue,
        notes_dir=notes,
    )
    assert denied.get("skipped") is True

    inbox = tmp_path / "inbox.jsonl"
    inbox.write_text(
        json.dumps(
            {
                "event_id": "inbox2",
                "label": "false_negative",
                "severity": "minor",
                "build_track": "daily_5pm",
                "research_eligible": True,
                "detail": "shadow gap",
                "source": "y",
                "notes": "",
                "category": "",
                "event_kind": "",
                "app_version": "0.1.23",
                "severity_reasons": ["default_minor"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    inbox_out = triage_inbox(inbox, queue_path=queue, notes_dir=notes)
    assert inbox_out["enqueued_count"] == 1
    assert mark_queue_status("export1", "done", queue_path=queue) is True
    assert len(pending_research_queue(queue)) == 1


def test_feedback_loop_wires_research_queue(
    tmp_path: Path, monkeypatch
) -> None:
    _isolate(tmp_path, monkeypatch)
    _seed_positive_mirror_compare()
    save_miss_consent("approved")
    event = record_miss_telemetry(
        label="miss",
        detail="credential path .ssh gap",
        source="~/.ssh/id_rsa",
        notes="exfil risk",
    )
    proposals = tmp_path / "proposals" / "miss-research"
    summary = process_pending_feedback(
        proposals_dir=proposals,
        actions_log=tmp_path / "actions.jsonl",
    )
    assert summary["count"] == 1
    action = summary["actions"][0]
    assert action["action"] == "miss_research"
    triage = action["details"]["handoff"]["triage"]
    assert triage["enqueued"] is True
    assert bot_paths.miss_research_queue_path().is_file()
    queued = pending_research_queue()
    assert any(row["event_id"] == event.event_id for row in queued)
    assert "miss_telemetry_triage" in summary["roles"]


def test_enqueue_skips_unknown_label(tmp_path: Path, monkeypatch) -> None:
    _isolate(tmp_path, monkeypatch)
    out = enqueue_miss_row(
        {
            "event_id": "x",
            "label": "version_mismatch",
            "research_eligible": True,
            "severity": "major",
            "build_track": "immediate_out_of_cycle",
        },
        queue_path=tmp_path / "q.jsonl",
        write_note=False,
    )
    assert out["enqueued"] is False
    assert out["reason"] == "not_miss_fp_fn"
