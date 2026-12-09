"""Simulated attack harness — synthetic canaries → LiveThreatMonitor inject."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from anti_ai_hacker.ui.live_signatures import clear_live_signature_cache
from tools.sim_attack.canary_fixtures import SIM_CANARY_TAG, build_canary_batch
from tools.sim_attack.runner import run_sim_attack

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_canary_batch_uses_live_signature_markers() -> None:
    clear_live_signature_cache()
    batch = build_canary_batch(refresh=True)
    assert batch.pack_ids
    assert "community_pack_v1" in batch.pack_ids
    blob = "\n".join(batch.process_commands).lower()
    assert SIM_CANARY_TAG.lower() in blob
    # Must include at least one process-shaped and one UA/canary-shaped fixture.
    assert any("artex" in cmd.lower() or "pentagi" in cmd.lower() or "hexstrike" in cmd.lower()
               or "cairn" in cmd.lower() for cmd in batch.process_commands)
    assert batch.file_snapshot
    assert batch.network_findings
    assert "process" in batch.expected_categories
    payload = batch.as_dict()
    assert payload["safety"].startswith("synthetic")
    # Network fixtures are port LiveFindings only — no C2 connection objects.
    assert all(f.category == "network" and f.source.isdigit() for f in batch.network_findings)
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


def test_cli_module_exits_zero(tmp_path: Path) -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "tools.sim_attack", "--json"],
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
    assert data["result"]["live_hit_count"] >= 3
