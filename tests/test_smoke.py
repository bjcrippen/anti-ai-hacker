"""Smoke tests for the simulate → evaluate → propose loop."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.cli import main
from anti_ai_hacker.defender import Defender
from anti_ai_hacker.evaluation import EvaluationLoop
from anti_ai_hacker.improvement import ImprovementProposer
from anti_ai_hacker.models import Verdict
from anti_ai_hacker.simulation import SimulationHarness


def test_harness_builds_labeled_batch() -> None:
    batch = SimulationHarness().build_default_batch()
    assert batch.baseline
    assert batch.mixed
    assert any(s.scenario != "benign_baseline" for s in batch.mixed)


def test_defender_blocks_injection_style_marker() -> None:
    harness = SimulationHarness()
    batch = harness.build_default_batch(include_rate_spike=False)
    defender = Defender()
    defender.fit_baseline(batch.baseline)
    flagged = [
        s
        for s in batch.mixed
        if "union select" in s.body.lower() or "or 1=1" in s.path.lower()
    ]
    assert flagged
    results = defender.classify_batch(flagged)
    assert any(r.verdict == Verdict.BLOCK for r in results)


def test_evaluation_and_proposals(tmp_path: Path) -> None:
    loop = EvaluationLoop()
    result = loop.run_round(1)
    assert result.metrics.total > 0
    proposals = ImprovementProposer(output_dir=tmp_path).propose(
        result.metrics, round_index=1
    )
    assert proposals
    assert all(p.output_path and Path(p.output_path).is_file() for p in proposals)


def test_cli_runs(tmp_path: Path, capsys) -> None:
    code = main(["--rounds", "1", "--proposals-dir", str(tmp_path)])
    assert code == 0
    out = capsys.readouterr().out
    assert "slipped_through" in out or "Round 1" in out
