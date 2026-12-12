"""Threat report popup actions: Allow / Disallow / Report error."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.ui.access_prompt import AccessGate
from anti_ai_hacker.ui.status_store import StatusEvent
from anti_ai_hacker.ui.threat_lists import build_threat_list_item
from anti_ai_hacker.ui.threat_report_popup import (
    ALLOW_ACTION_LABEL,
    DEFAULT_THREAT_REPORT_ACTIONS,
    DISALLOW_ACTION_LABEL,
    REPORT_ERROR_ACTION_LABEL,
    THREAT_REPORT_TITLE,
    ThreatReportAction,
    apply_threat_report_action,
    build_threat_report_body,
    run_threat_report,
)


def _item(
    kind: str,
    detail: str,
    *,
    source: str = "",
    eid: str = "evt-1",
):
    event = StatusEvent(
        timestamp=1_700_000_100.0,
        kind=kind,
        detail=detail,
        client_ip=source,
        event_id=eid,
    )
    item = build_threat_list_item(event)
    assert item is not None
    return item


def test_default_actions_are_extensible_catalog() -> None:
    assert THREAT_REPORT_TITLE == "Threat report"
    ids = [a.action_id for a in DEFAULT_THREAT_REPORT_ACTIONS]
    assert ids == ["allow", "disallow", "report_error"]
    assert ALLOW_ACTION_LABEL == "Allow"
    assert DISALLOW_ACTION_LABEL == "Disallow"
    assert REPORT_ERROR_ACTION_LABEL == "Report error"
    # Extra actions can append without changing the three defaults.
    extended = DEFAULT_THREAT_REPORT_ACTIONS + (
        ThreatReportAction("quarantine", "Quarantine"),
    )
    assert [a.action_id for a in extended][-1] == "quarantine"


def test_report_body_plain_then_technical() -> None:
    item = _item(
        "live_process",
        "malicious_agent process match 'artex': evil.exe --c2",
        source="artex",
    )
    body = build_threat_report_body(item)
    assert item.plain_summary in body
    assert "Possible AI threat" in body
    assert "Allow" in body and "Disallow" in body and "Report error" in body
    assert "Technical detail" in body
    assert "malicious_agent" in body  # secondary only


def test_allow_and_disallow_use_access_gate() -> None:
    gate = AccessGate()
    item = _item(
        "live_process",
        "malicious_agent process match 'hexstrike': hs.exe",
        source="hexstrike",
        eid="live-1",
    )
    allowed = apply_threat_report_action(item, "allow", gate=gate)
    assert allowed.action_id == "allow"
    assert allowed.attempt is not None
    assert allowed.attempt.state == "allowed"
    assert gate.may_proceed(allowed.attempt.attempt_id) is True

    denied = apply_threat_report_action(item, "disallow", gate=gate)
    assert denied.action_id == "disallow"
    assert denied.attempt is not None
    assert denied.attempt.state == "denied"
    assert gate.is_held_blocked(denied.attempt.attempt_id) is True


def test_disallow_from_access_hold_event_id(tmp_path: Path) -> None:
    gate = AccessGate()
    from anti_ai_hacker.ui.access_prompt import finding_to_access_attempt
    from anti_ai_hacker.ui.threat_report_popup import _EventFinding

    finding = _EventFinding(
        category="process",
        detail="malicious_agent canary 'artx_probe' in cmdline",
        source="artx_probe",
    )
    attempt = gate.register(finding_to_access_attempt(finding))
    item = _item(
        "access_hold",
        (
            f"Held for Allow/Deny — Process / agent signal: artx_probe "
            f"(id={attempt.attempt_id})"
        ),
        eid="hold-1",
    )
    result = apply_threat_report_action(item, "disallow", gate=gate)
    assert result.attempt is not None
    assert result.attempt.attempt_id == attempt.attempt_id
    assert result.attempt.state == "denied"


def test_report_error_writes_miss_telemetry(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    from anti_ai_hacker.bots.paths import miss_telemetry_path

    path = miss_telemetry_path()
    gate = AccessGate()
    item = _item(
        "live_network",
        "listening on AI-tooling port 11434",
        source="11434",
        eid="net-1",
    )
    result = apply_threat_report_action(
        item, "report_error", gate=gate, notes="Looks wrong"
    )
    assert result.action_id == "report_error"
    assert result.telemetry_label == "error"
    assert path.is_file()
    text = path.read_text(encoding="utf-8")
    assert '"label": "error"' in text or '"label":"error"' in text


def test_run_threat_report_with_injected_prompt() -> None:
    gate = AccessGate()
    item = _item(
        "live_file",
        "AI-malware file IOC appeared: C:\\Temp\\evil.ps1",
        source="evil.ps1",
    )
    result = run_threat_report(
        item,
        gate=gate,
        prompt=lambda _item: "allow",
    )
    assert result is not None
    assert result.action_id == "allow"
    assert result.attempt is not None
    assert result.attempt.state == "allowed"

    dismissed = run_threat_report(
        item,
        gate=gate,
        prompt=lambda _item: None,
    )
    assert dismissed is None
