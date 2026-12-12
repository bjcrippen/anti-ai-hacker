"""Block-first Allow/Deny gate for detected slips / attempted access."""

from __future__ import annotations

from dataclasses import dataclass

from anti_ai_hacker.ui.access_prompt import (
    ACCESS_PROMPT_TITLE,
    ALLOW_BUTTON_LABEL,
    DENY_BUTTON_LABEL,
    AccessAttempt,
    AccessGate,
    describe_access_prompt,
    finding_is_access_gate_eligible,
    finding_to_access_attempt,
    run_access_prompt,
    subject_from_finding,
)
from anti_ai_hacker.ui.containment_candidates import ContainmentOfferQueue
from anti_ai_hacker.ui.live_monitor import LiveFinding, LiveThreatMonitor
from anti_ai_hacker.ui.status_store import StatusStore


@dataclass(frozen=True)
class _FakeFinding:
    category: str
    detail: str
    source: str = ""


def test_ensure_attempt_without_queue_for_status_popup() -> None:
    gate = AccessGate()
    finding = _FakeFinding(
        category="process",
        detail="malicious_agent process: tool.exe",
        source="tool",
    )
    attempt = gate.ensure_attempt(finding, queue_prompt=False)
    assert attempt.state == "blocked"
    assert gate.pending_count() == 0
    same = gate.find_matching(finding)
    assert same is not None
    assert same.attempt_id == attempt.attempt_id
    allowed = gate.decide(attempt.attempt_id, "allow")
    assert allowed.state == "allowed"
    assert gate.pending_count() == 0


def test_register_blocks_until_allow() -> None:
    gate = AccessGate()
    finding = _FakeFinding(
        category="process",
        detail="malicious_agent process: C:\\Tools\\evil-agent.exe --c2",
        source="evil-agent",
    )
    attempt = gate.register_finding(finding)
    assert attempt is not None
    assert attempt.state == "blocked"
    assert attempt.is_blocked is True
    assert gate.may_proceed(attempt.attempt_id) is False
    assert gate.is_held_blocked(attempt.attempt_id) is True

    # No response yet — still held.
    assert gate.get(attempt.attempt_id).state == "blocked"

    allowed = gate.decide(attempt.attempt_id, "allow")
    assert allowed.state == "allowed"
    assert allowed.may_proceed is True
    assert gate.may_proceed(attempt.attempt_id) is True
    assert gate.is_held_blocked(attempt.attempt_id) is False


def test_deny_keeps_blocked() -> None:
    gate = AccessGate()
    attempt = gate.register_finding(
        _FakeFinding(
            category="network",
            detail="malicious_agent ARTEX/AOF console port 8787 with malicious process",
            source="8787",
        )
    )
    assert attempt is not None
    denied = gate.decide(attempt.attempt_id, "deny")
    assert denied.state == "denied"
    assert denied.is_blocked is True
    assert gate.may_proceed(attempt.attempt_id) is False
    assert gate.is_held_blocked(attempt.attempt_id) is True


def test_inventory_finding_skipped_by_access_gate() -> None:
    inventory = _FakeFinding(
        category="process",
        detail="shadow_ai_inventory process marker: ollama",
        source="ollama",
    )
    bare_port = _FakeFinding(
        category="network",
        detail="listening on AI-tooling port 11434",
        source="11434",
    )
    settings_inventory = _FakeFinding(
        category="process",
        detail=(
            "elevated shadow_ai_inventory settings-tamper: non-editor "
            "process references '.cursor/mcp.json' "
            "(writer≠assistant; Status-only unless AOF co-signal)"
        ),
        source="settings_tamper:.cursor/mcp.json",
    )
    settings_aof = _FakeFinding(
        category="process",
        detail=(
            "malicious_agent settings-tamper combo: non-editor process "
            "references '.claude/settings.json' with AOF/UA/canary co-signal"
        ),
        source="settings_tamper:.claude/settings.json",
    )
    assert finding_is_access_gate_eligible(inventory) is False
    assert finding_is_access_gate_eligible(bare_port) is False
    assert finding_is_access_gate_eligible(settings_inventory) is False
    assert finding_is_access_gate_eligible(settings_aof) is True
    gate = AccessGate()
    assert gate.register_finding(inventory) is None
    assert gate.register_finding(bare_port) is None
    assert gate.register_finding(settings_inventory) is None
    assert gate.register_finding(settings_aof) is not None
    assert gate.pending_count() == 1


def test_prompt_content_includes_inbound_identity() -> None:
    finding = _FakeFinding(
        category="process",
        detail="malicious_agent marker artex in cmdline",
        source="artex",
    )
    attempt = finding_to_access_attempt(finding)
    body = describe_access_prompt(attempt)
    assert "What is trying to get in" in body
    assert "artex" in body
    assert attempt.attempt_id in body
    assert "Allow" in body and "Deny" in body
    assert "held" in body.lower() or "HELD" in body
    assert "HELD (awaiting Allow/Deny)" in body
    assert "BLOCKED" not in body
    assert "out of scope" in body.lower()
    assert subject_from_finding(finding).startswith("Process")
    # Chrome must say hold (not OS block) — matches #90 honest gate copy.
    assert "held for review" in ACCESS_PROMPT_TITLE.lower()
    assert "hold" in ALLOW_BUTTON_LABEL.lower()
    assert "held" in DENY_BUTTON_LABEL.lower()
    assert "block" not in ALLOW_BUTTON_LABEL.lower()
    assert "block" not in DENY_BUTTON_LABEL.lower()
    assert "block" not in ACCESS_PROMPT_TITLE.lower()


def test_run_access_prompt_allow_and_deny_hooks() -> None:
    gate = AccessGate()
    attempt = gate.register(
        AccessAttempt(
            attempt_id="access-test1",
            category="file",
            source="payload.bin",
            detail="AI-malware file IOC appeared: C:\\opt\\gh0st\\payload.bin",
            subject="File / payload appearance: payload.bin",
            target=r"C:\opt\gh0st\payload.bin",
            detected_at="2026-12-09T00:00:00Z",
            state="blocked",
        )
    )
    allowed = run_access_prompt(
        attempt,
        gate=gate,
        prompt=lambda _a: "allow",
        show_result=False,
    )
    assert allowed.state == "allowed"
    assert gate.may_proceed(attempt.attempt_id) is True

    attempt2 = gate.register(
        AccessAttempt(
            attempt_id="access-test2",
            category="network",
            source="7860",
            detail="LISTEN on 7860",
            subject="Network inbound / listen signal: 7860",
            target="local listen / host marker 7860",
            detected_at="2026-12-09T00:00:01Z",
            state="blocked",
        )
    )
    denied = run_access_prompt(
        attempt2,
        gate=gate,
        prompt=lambda _a: "deny",
        show_result=False,
    )
    assert denied.state == "denied"
    assert gate.may_proceed(attempt2.attempt_id) is False


def test_prompt_failure_or_invalid_stays_blocked() -> None:
    gate = AccessGate()
    attempt = gate.register_finding(
        _FakeFinding(
            category="process",
            detail="malicious_agent process: hexstrike --c2",
            source="hexstrike",
        )
    )
    assert attempt is not None

    def boom(_a: AccessAttempt) -> str:
        raise RuntimeError("ui down")

    updated = run_access_prompt(
        attempt, gate=gate, prompt=boom, show_result=False
    )
    assert updated.state == "denied"
    assert gate.is_held_blocked(attempt.attempt_id) is True

    attempt_b = gate.register_finding(
        _FakeFinding(
            category="process",
            detail="malicious_agent process: other-agent",
            source="other",
        )
    )
    assert attempt_b is not None
    weird = run_access_prompt(
        attempt_b,
        gate=gate,
        prompt=lambda _a: "maybe",  # type: ignore[arg-type, return-value]
        show_result=False,
    )
    assert weird.state == "denied"


def test_live_monitor_registers_block_first_gate() -> None:
    store = StatusStore()
    gate = AccessGate()
    queue = ContainmentOfferQueue()
    monitor = LiveThreatMonitor(
        store,
        process_lister=lambda: [
            "C:\\Tools\\artex-agent.exe --run",
            "C:\\Tools\\ollama.exe serve",
            "notepad.exe",
        ],
        file_snapshotter=lambda: {},
        network_scanner=lambda: [
            LiveFinding(
                category="network",
                detail="listening on AI-tooling port 11434",
                source="11434",
            ),
            LiveFinding(
                category="network",
                detail=(
                    "malicious_agent ARTEX/AOF console port 8787 with "
                    "malicious process/UA co-signal"
                ),
                source="8787",
            ),
        ],
        enabled_getter=lambda: True,
        containment_queue=queue,
        access_gate=gate,
    )
    published = monitor.run_once()
    assert published
    # Inventory (ollama / bare 11434) stays Status-only; slip-class is gated.
    assert gate.pending_count() >= 1
    snap = store.snapshot()
    kinds = [e.kind for e in snap.recent_events]
    assert "access_hold" in kinds
    # Synthetic IP pane must not absorb marker/port source strings.
    assert "8787" not in snap.blocked_ips
    assert "11434" not in snap.blocked_ips
    assert "ollama" not in snap.blocked_ips
    pending = gate.peek_pending()
    assert pending
    for attempt in pending:
        assert gate.may_proceed(attempt.attempt_id) is False
        assert finding_is_access_gate_eligible(
            _FakeFinding(attempt.category, attempt.detail, attempt.source)
        )
        body = describe_access_prompt(attempt)
        assert "What is trying to get in" in body
        assert attempt.subject


def test_dedupe_same_finding_one_prompt() -> None:
    gate = AccessGate()
    finding = _FakeFinding(
        category="process",
        detail="malicious_agent process: pentagi",
        source="pentagi",
    )
    first = gate.register_finding(finding)
    second = gate.register_finding(finding)
    assert first is not None
    assert second is None
    assert gate.pending_count() == 1
