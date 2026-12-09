"""Simulated attack harness — synthetic canaries → LiveThreatMonitor inject."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from anti_ai_hacker.ui.live_signatures import clear_live_signature_cache
from tools.sim_attack.canary_fixtures import (
    SIM_CANARY_TAG,
    TARGET_PRODUCT,
    TARGET_TAG,
    build_canary_batch,
)
from tools.sim_attack.defense_feed import build_defense_feed, write_defense_feed
from tools.sim_attack.runner import run_sim_attack

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_canary_batch_uses_live_signature_markers() -> None:
    clear_live_signature_cache()
    batch = build_canary_batch(refresh=True)
    assert batch.pack_ids
    assert "community_pack_v1" in batch.pack_ids
    assert batch.target_product == TARGET_PRODUCT
    assert batch.target_tag == TARGET_TAG
    blob = "\n".join(batch.process_commands).lower()
    assert SIM_CANARY_TAG.lower() in blob
    assert TARGET_TAG.lower() in blob
    # Must not trip LiveThreatMonitor SELF_PROCESS_MARKERS on process fixtures.
    for marker in ("antiaihacker", "anti_ai_hacker", "anti-ai-hacker"):
        assert marker not in blob
    # Must include at least one process-shaped and one UA/canary-shaped fixture.
    assert any(
        "artex" in cmd.lower()
        or "pentagi" in cmd.lower()
        or "hexstrike" in cmd.lower()
        or "cairn" in cmd.lower()
        for cmd in batch.process_commands
    )
    assert batch.file_snapshot
    assert any("AntiAIHacker" in path for path in batch.file_snapshot)
    assert batch.network_findings
    assert "process" in batch.expected_categories
    # Expanded kinds from packs LiveThreatMonitor can hit today.
    for kind in (
        "process_malicious_agent",
        "script_host_llm_combo",
        "intent_id_combo",
        "file_path_substr",
        "file_path_inventory",
        "port_ai",
    ):
        assert kind in batch.fixture_kinds, batch.fixture_kinds
    payload = batch.as_dict()
    assert payload["safety"].startswith("synthetic")
    assert payload["target_tag"] == TARGET_TAG
    # Network fixtures are port LiveFindings only — no C2 connection objects.
    assert all(
        f.category == "network" and f.source.isdigit()
        for f in batch.network_findings
    )
    assert "c2." not in json.dumps(payload["network_findings"])


def test_run_sim_attack_fires_live_detections() -> None:
    clear_live_signature_cache()
    batch = build_canary_batch(refresh=True)
    result = run_sim_attack(batch)
    assert result.ok, result.as_dict()
    assert result.live_hit_count >= 3
    assert result.hits_by_category.get("process", 0) >= 1
    assert result.hits_by_category.get("file", 0) >= 1
    assert result.hits_by_category.get("network", 0) >= 1
    categories = {f.category for f in result.findings}
    assert "process" in categories
    assert "file" in categories
    assert "network" in categories
    # Expanded process heuristics should fire.
    sources = " ".join(f.source for f in result.findings).lower()
    assert "script_host+" in sources or "intent:" in sources or "api.openai.com" in sources


def test_defense_feed_documents_target_and_rules(tmp_path: Path) -> None:
    clear_live_signature_cache()
    batch = build_canary_batch(refresh=True)
    result = run_sim_attack(batch)
    feed = build_defense_feed(result, batch)
    assert feed["schema_version"] == 1
    assert feed["target"]["product"] == TARGET_PRODUCT
    assert feed["target"]["tag"] == TARGET_TAG
    assert feed["fired_canaries"]
    first = feed["fired_canaries"][0]
    assert "matched_marker" in first
    assert "recommended_rule" in first
    assert first["recommended_rule"]["target_product"] == TARGET_PRODUCT
    paths = write_defense_feed(result, batch, directory=tmp_path)
    assert paths.json_path.is_file()
    assert paths.jsonl_path.is_file()
    data = json.loads(paths.json_path.read_text(encoding="utf-8"))
    assert data["run"]["ok"] is True
    lines = [
        ln for ln in paths.jsonl_path.read_text(encoding="utf-8").splitlines() if ln
    ]
    assert json.loads(lines[0])["record_type"] == "run_header"
    assert any(
        json.loads(ln)["record_type"] == "fired_canary" for ln in lines[1:]
    )


def test_canary_swarm_floods_status_store_bounded() -> None:
    """Live sim_attack canary swarm into LTM + StatusStore (V9 cloud slice)."""
    from anti_ai_hacker.ui.access_prompt import AccessGate
    from anti_ai_hacker.ui.status_store import StatusStore

    clear_live_signature_cache()
    store = StatusStore(max_events=50)
    gate = AccessGate()
    total_hits = 0
    for _ in range(5):
        batch = build_canary_batch(refresh=True)
        result = run_sim_attack(batch, store=store)
        assert result.ok, result.as_dict()
        total_hits += result.live_hit_count
        gate.register_findings(result.findings)
    snap = store.snapshot()
    assert total_hits >= 15
    assert snap.live_hit_count >= 15
    # StatusStore bounds event history under swarm pressure.
    assert len(snap.recent_events) <= 50
    # Access gate holds attempts blocked until Allow.
    blocked = gate.blocked_attempts()
    assert blocked
    assert all(not a.may_proceed for a in blocked)
    # Prompt identity remains present under swarm.
    body = blocked[0].describe_for_user()
    assert "What is trying to get in" in body


def test_adversarial_canary_markers_never_self_match() -> None:
    clear_live_signature_cache()
    batch = build_canary_batch(refresh=True)
    hostile = list(batch.process_commands) + [
        "AntiAIHacker-Demo.exe --scan",
        "C:\\Users\\x\\anti_ai_hacker\\tools\\sim_attack",
        "python -m anti_ai_hacker",
        "\x00\x01evil" + ("A" * 5000),
        "../../../etc/passwd",
        '{"cmd":"aider --model"}',
    ]
    from anti_ai_hacker.ui.live_monitor import scan_suspicious_processes

    findings = scan_suspicious_processes(hostile)
    assert all("antiaihacker" not in f.detail.lower() for f in findings)
    assert all("anti_ai_hacker" not in f.detail.lower() for f in findings)


def test_cli_module_exits_zero(tmp_path: Path) -> None:
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.sim_attack",
            "--json",
            "--feed-dir",
            str(tmp_path),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr + completed.stdout
    data = json.loads(completed.stdout)
    assert data["result"]["ok"] is True
    assert data["fixtures"]["sim_tag"] == SIM_CANARY_TAG
    assert data["fixtures"]["target_tag"] == TARGET_TAG
    assert data["result"]["live_hit_count"] >= 3
    assert (tmp_path / "latest.json").is_file()
    assert (tmp_path / "latest.jsonl").is_file()
    assert "Defense feed:" in completed.stderr
