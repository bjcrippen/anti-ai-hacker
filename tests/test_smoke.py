"""Smoke tests for the simulate → evaluate → propose loop."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker.cli import main
from anti_ai_hacker.defender import Defender
from anti_ai_hacker.evaluation import EvaluationLoop
from anti_ai_hacker.improvement import ImprovementProposer
from anti_ai_hacker.models import Verdict
from anti_ai_hacker.simulation import SimulationHarness
from anti_ai_hacker.simulation import generators


def test_harness_builds_labeled_batch() -> None:
    batch = SimulationHarness().build_default_batch()
    assert batch.baseline
    assert batch.mixed
    patterns = {s.pattern for s in batch.mixed}
    assert "prompt_injection" in patterns
    assert "ai_phishing" in patterns
    assert "model_poisoning_probe" in patterns
    assert "llm_fuzz_campaign" in patterns
    assert "vuln_scan_bot" in patterns


def test_defender_blocks_injection_style_marker() -> None:
    harness = SimulationHarness()
    batch = harness.build_default_batch(include_rate_spike=False, include_ai_patterns=False)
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


def test_evaluation_reports_per_pattern(tmp_path: Path) -> None:
    loop = EvaluationLoop()
    result = loop.run_round(1)
    assert result.metrics.total > 0
    assert result.metrics.by_pattern
    names = {p.pattern for p in result.metrics.by_pattern}
    assert "prompt_injection" in names
    proposals = ImprovementProposer(output_dir=tmp_path).propose(
        result.metrics,
        samples_by_id=result.samples_by_id,
        round_index=1,
    )
    assert proposals
    assert all(p.output_path and Path(p.output_path).is_file() for p in proposals)


def test_ai_pattern_generators_are_synthetic() -> None:
    samples = generators.ai_driven_pattern_samples()
    assert samples
    assert all(s.label.value == "attack_like" for s in samples)
    assert all("placeholder" in (s.body + s.path).lower()
               or "synth-" in s.headers.get("user-agent", "").lower()
               or s.pattern in {"vuln_scan_bot", "llm_fuzz_campaign", "prompt_injection",
                                "ai_phishing", "model_poisoning_probe"}
               for s in samples)


def test_cli_runs(tmp_path: Path, capsys) -> None:
    code = main(["--rounds", "1", "--proposals-dir", str(tmp_path)])
    assert code == 0
    out = capsys.readouterr().out
    assert "Per-pattern detection" in out
    assert "prompt_injection" in out


def test_three_ai_patterns_no_longer_slip() -> None:
    result = EvaluationLoop().run_round(1)
    by = {p.pattern: p for p in result.metrics.by_pattern}
    for name in ("ai_phishing", "model_poisoning_probe", "prompt_injection"):
        assert by[name].slipped_through == 0, name
        assert by[name].detection_rate == 1.0, name
    assert result.metrics.false_positive_rate == 0.0
