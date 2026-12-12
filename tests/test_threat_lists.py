"""Two-list AI vs non-AI threat presentation helpers."""

from __future__ import annotations

from anti_ai_hacker.ui.status_store import StatusEvent
from anti_ai_hacker.ui.threat_lists import (
    AI_THREATS_SECTION_TITLE,
    NON_AI_THREATS_SECTION_TITLE,
    THREAT_LIST_ACTION_HINT,
    classify_threat,
    format_threat_list_line,
    is_threat_list_event,
    parse_access_attempt_id,
    partition_threat_events,
    plain_threat_summary,
)
from anti_ai_hacker.ui.threat_report_popup import (
    ALLOW_ACTION_LABEL,
    DISALLOW_ACTION_LABEL,
    REPORT_ERROR_ACTION_LABEL,
)


def _event(kind: str, detail: str, *, source: str = "", eid: str = "e1") -> StatusEvent:
    return StatusEvent(
        timestamp=1_700_000_000.0,
        kind=kind,
        detail=detail,
        client_ip=source,
        event_id=eid,
    )


def test_section_titles_are_glanceable() -> None:
    assert AI_THREATS_SECTION_TITLE == "Possible AI threats"
    assert NON_AI_THREATS_SECTION_TITLE == "Possible non-AI threats"


def test_threat_list_action_hint_names_report_actions() -> None:
    """Status lists must teach click/Enter → Allow / Disallow / Report error."""
    hint = THREAT_LIST_ACTION_HINT
    assert "Select a row" in hint
    assert "click" in hint.lower()
    assert "Enter" in hint
    assert ALLOW_ACTION_LABEL in hint
    assert DISALLOW_ACTION_LABEL in hint
    assert REPORT_ERROR_ACTION_LABEL in hint


def test_classify_ai_vs_non_ai_from_existing_signals() -> None:
    ai = classify_threat(
        "live_process",
        "malicious_agent process match 'artex': evil.exe",
        "artex",
    )
    assert ai.bucket == "ai"
    assert ai.confidence == "known"

    inventory = classify_threat(
        "live_process",
        "shadow_ai_inventory process match 'ollama': ollama serve",
        "ollama",
    )
    assert inventory.bucket == "ai"

    sensitive = classify_threat(
        "live_file",
        "new path under sensitive watch: /home/u/.ssh/id_rsa.bak",
    )
    assert sensitive.bucket == "non_ai"
    assert sensitive.confidence == "known"

    unknown = classify_threat("live_network", "unexpected signal xyz")
    assert unknown.bucket == "non_ai"
    assert unknown.confidence == "unknown"


def test_plain_language_avoids_jargon() -> None:
    summary = plain_threat_summary(
        "live_process",
        "malicious_agent process match 'artex': C:\\Tools\\artex.exe --c2",
        "artex",
    )
    assert "artex" not in summary.lower()
    assert "c2" not in summary.lower()
    assert "process match" not in summary.lower()
    assert "AI hacking" in summary or "AI" in summary

    port = plain_threat_summary(
        "live_network",
        "listening on AI-tooling port 11434",
        "11434",
    )
    assert "11434" not in port
    assert "port" not in port.lower()
    assert "AI service" in port

    watch = plain_threat_summary(
        "live_file",
        "new path under sensitive watch: C:\\Users\\a\\.ssh\\known_hosts",
    )
    assert ".ssh" not in watch
    assert "private folder" in watch

    unknown = plain_threat_summary("live_hit", "weird")
    assert "not sure" in unknown.lower()


def test_list_line_is_time_plus_plain_only() -> None:
    event = _event(
        "live_process",
        "malicious_agent user-agent/marker 'artex-selfupdate' in cmdline",
        source="artex-selfupdate",
    )
    line = format_threat_list_line(event)
    assert "malicious_agent" not in line
    assert "artex-selfupdate" not in line
    assert "live_process" not in line
    assert ":" in line  # HH:MM:SS


def test_partition_two_lists_filters_bookkeeping() -> None:
    events = (
        _event(
            "live_process",
            "malicious_agent process match 'hexstrike': hs",
            eid="a1",
        ),
        _event(
            "live_file",
            "new path under sensitive watch: /tmp/x",
            eid="n1",
        ),
        _event("eval", "eval complete: blocked=1", eid="skip"),
        _event("info", "DEMO MODE", eid="skip2"),
        _event(
            "blocked",
            "DEMO blocked synthetic classic_injection_marker (x)",
            eid="b1",
        ),
        _event(
            "blocked",
            "DEMO blocked synthetic prompt_injection (y)",
            eid="b2",
        ),
    )
    ai, non_ai = partition_threat_events(events)
    assert [i.event_id for i in ai] == ["a1", "b2"]
    assert [i.event_id for i in non_ai] == ["n1", "b1"]
    assert is_threat_list_event(events[2]) is False


def test_parse_access_attempt_id() -> None:
    detail = (
        "Held for Allow/Deny — Process / agent signal: artex "
        "(id=access-abcdef123456)"
    )
    assert parse_access_attempt_id(detail) == "access-abcdef123456"
    assert parse_access_attempt_id("no id here") is None
