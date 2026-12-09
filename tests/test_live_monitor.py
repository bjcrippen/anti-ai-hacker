"""Unit tests for Live Threat Monitor (surface hits; confirm-gated containment)."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.ui.live_monitor import (
    LiveFinding,
    LiveThreatMonitor,
    diff_file_snapshots,
    parse_listen_ports,
    scan_suspicious_processes,
)
from anti_ai_hacker.ui.live_settings import (
    DEFAULT_ENABLED,
    is_live_monitor_enabled,
    live_settings_path,
    save_live_monitor_enabled,
    toggle_live_monitor,
)
from anti_ai_hacker.ui.status_store import StatusStore


def test_live_monitor_default_enabled(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    path = live_settings_path()
    assert not path.is_file()
    assert is_live_monitor_enabled() is True
    assert DEFAULT_ENABLED is True
    assert path.is_file()
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["enabled"] is True


def test_live_monitor_toggle_persists(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert is_live_monitor_enabled() is True
    assert toggle_live_monitor() is False
    assert is_live_monitor_enabled() is False
    assert toggle_live_monitor() is True


def test_scan_suspicious_processes_matches_agent_cli() -> None:
    findings = scan_suspicious_processes(
        [
            "/usr/bin/aider --model gpt-4",
            "C:\\Tools\\ollama.exe",
            "AntiAIHacker-Demo.exe",  # self — must not match
            "notepad.exe",
        ]
    )
    markers = {f.source for f in findings}
    assert "aider" in markers
    assert "ollama" in markers
    assert all("antiaihacker" not in f.detail.lower() for f in findings)


def test_diff_file_snapshots_detects_new_and_mtime() -> None:
    previous = {"/tmp/sensitive/id_rsa": 100.0}
    current = {
        "/tmp/sensitive/id_rsa": 200.0,
        "/tmp/sensitive/new_key": 200.0,
    }
    findings = diff_file_snapshots(previous, current)
    assert any("mtime change" in f.detail for f in findings)
    assert any("new path" in f.detail for f in findings)


def test_parse_listen_ports_windows_ignores_remote_and_non_listen() -> None:
    netstat_an = """
Active Connections

  Proto  Local Address          Foreign Address        State
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING
  TCP    192.168.1.20:52144     10.0.0.5:8080          ESTABLISHED
  TCP    192.168.1.20:52150     52.1.2.3:5000          TIME_WAIT
  UDP    0.0.0.0:5001           *:*
  TCP    [::]:7860              [::]:0                 LISTENING
  TCP    127.0.0.1:11434        0.0.0.0:0              LISTENING
"""
    ports = {f.source for f in parse_listen_ports(netstat_an)}
    assert ports == {"7860", "11434"}


def test_parse_listen_ports_posix_ss_and_netstat() -> None:
    ss = (
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
        "tcp   LISTEN 0      4096   127.0.0.1:1234     0.0.0.0:*\n"
        "tcp   LISTEN 0      4096   127.0.0.1:50001    0.0.0.0:*\n"
    )
    # 8080 is ports_noisy_require_process — needs an AI/agent process co-signal.
    netstat = "tcp 0 0 127.0.0.1:8080 0.0.0.0:* LISTEN\n"
    assert {f.source for f in parse_listen_ports(ss)} == {"1234"}
    assert parse_listen_ports(netstat) == []
    assert {
        f.source for f in parse_listen_ports(netstat, process_hit=True)
    } == {"8080"}


def test_live_monitor_reports_every_change_to_same_sensitive_file() -> None:
    snapshots = iter([{"k": 1.0}, {"k": 2.0}, {"k": 3.0}])
    monitor = LiveThreatMonitor(
        StatusStore(),
        process_lister=lambda: [],
        file_snapshotter=lambda: next(snapshots),
        network_scanner=lambda: [],
        enabled_getter=lambda: True,
    )
    assert [len(monitor.run_once()) for _ in range(3)] == [0, 1, 1]


def test_live_monitor_records_hits_separately_from_eval() -> None:
    store = StatusStore()
    store.record_eval(
        total=10,
        blocked=2,
        slipped=0,
        false_positives=0,
        detection_rate=1.0,
        false_positive_rate=0.0,
        by_pattern={},
        blocked_sample_ids=["syn-1"],
    )

    monitor = LiveThreatMonitor(
        store,
        interval_sec=60.0,
        process_lister=lambda: ["python -m aider chat"],
        file_snapshotter=lambda: {},
        network_scanner=lambda: [
            LiveFinding(
                category="network",
                detail="listening on AI-tooling port 11434",
                source="11434",
            )
        ],
        enabled_getter=lambda: True,
    )
    published = monitor.run_once()
    assert published
    snap = store.snapshot()
    assert snap.live_hit_count >= 2
    assert snap.live_hits_by_category.get("process", 0) >= 1
    assert snap.live_hits_by_category.get("network", 0) >= 1
    assert snap.blocked == 2  # synthetic eval unchanged
    assert any(e.kind.startswith("live_") for e in snap.recent_events)
    assert any(e.kind == "eval" for e in snap.recent_events)
    # Second pass should not re-count the same findings.
    again = monitor.run_once()
    assert again == []
    assert store.snapshot().live_hit_count == snap.live_hit_count


def test_live_monitor_disabled_publishes_nothing(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    save_live_monitor_enabled(False)
    store = StatusStore()
    monitor = LiveThreatMonitor(
        store,
        process_lister=lambda: ["ollama serve"],
        file_snapshotter=lambda: {"x": 1.0},
        network_scanner=lambda: [
            LiveFinding(category="network", detail="port", source="11434")
        ],
        enabled_getter=is_live_monitor_enabled,
    )
    assert monitor.run_once() == []
    assert store.snapshot().live_hit_count == 0


def test_status_store_live_fields_in_snapshot() -> None:
    store = StatusStore()
    store.set_live_enabled(True)
    store.record_live_hit(category="process", detail="ollama running", source="ollama")
    store.note_live_scan()
    snap = store.snapshot()
    assert snap.live_enabled is True
    assert snap.live_hit_count == 1
    assert snap.live_hits_by_category == {"process": 1}
    assert snap.last_live_scan_at is not None


def test_adversarial_status_store_inputs_bounded() -> None:
    store = StatusStore(max_events=20, max_ips=5)
    huge = "A" * 50_000
    nasty = "\x00\x01../" + huge
    for i in range(40):
        store.record_live_hit(
            category="process",
            detail=nasty,
            source=f"src-{i}-{huge[:32]}",
        )
        store.note_blocked_ip(f"10.0.0.{i}")
        store.add_event("access_blocked", nasty)
    snap = store.snapshot()
    assert len(snap.recent_events) <= 20
    assert len(snap.blocked_ips) <= 5
    assert snap.live_hit_count == 40


def test_corrupt_live_settings_falls_back_to_default(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    path = live_settings_path()
    path.write_text("{not-json", encoding="utf-8")
    assert is_live_monitor_enabled() is DEFAULT_ENABLED
    path.write_text('{"enabled": "sometimes"}\n', encoding="utf-8")
    # bool("sometimes") is True — document current recovery (truthy string).
    assert is_live_monitor_enabled() is True
