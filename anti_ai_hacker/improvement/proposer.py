"""Propose concrete defender changes from evaluation results — review only."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from anti_ai_hacker.models import EvaluationMetrics, ImprovementProposal, Verdict


class ImprovementProposer:
    """
    Turn metrics + missed samples into suggested diffs / rule files.

    Important: this module writes proposals for humans. It does **not** patch
    the running defender or rewrite package source automatically.
    """

    def __init__(self, output_dir: str | Path = "proposals") -> None:
        self.output_dir = Path(output_dir)

    def propose(
        self,
        metrics: EvaluationMetrics,
        samples_by_id: dict[str, object] | None = None,
        round_index: int = 1,
    ) -> list[ImprovementProposal]:
        proposals: list[ImprovementProposal] = []
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base_id = f"r{round_index}-{stamp}"

        if metrics.slipped_through > 0:
            proposals.append(self._missed_detection_proposal(base_id, metrics))
        if metrics.false_positive_rate > 0.05:
            proposals.append(self._false_positive_proposal(base_id, metrics))
        if metrics.detection_rate < 0.9:
            proposals.append(self._threshold_proposal(base_id, metrics))
        if not proposals:
            proposals.append(self._maintain_proposal(base_id, metrics))

        self.output_dir.mkdir(parents=True, exist_ok=True)
        written: list[ImprovementProposal] = []
        for proposal in proposals:
            path = self.output_dir / f"{proposal.proposal_id}.md"
            path.write_text(self._render_markdown(proposal, metrics), encoding="utf-8")
            # Also drop a machine-readable sidecar for tooling.
            sidecar = self.output_dir / f"{proposal.proposal_id}.json"
            sidecar.write_text(
                json.dumps(
                    {
                        "proposal_id": proposal.proposal_id,
                        "title": proposal.title,
                        "rationale": proposal.rationale,
                        "threshold_adjustments": proposal.threshold_adjustments,
                        "auto_apply": False,
                        "metrics": metrics.as_dict(),
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            written.append(
                ImprovementProposal(
                    proposal_id=proposal.proposal_id,
                    title=proposal.title,
                    rationale=proposal.rationale,
                    suggested_diff=proposal.suggested_diff,
                    new_rule_snippet=proposal.new_rule_snippet,
                    threshold_adjustments=proposal.threshold_adjustments,
                    output_path=str(path),
                )
            )
        return written

    def _missed_detection_proposal(
        self, base_id: str, metrics: EvaluationMetrics
    ) -> ImprovementProposal:
        missed = [
            c
            for c in metrics.details
            if c.verdict == Verdict.ALLOW
            # Slip-throughs are inferred from FN count; surface top allow reasons gaps.
        ]
        # Prefer samples with attack-like feature spikes that were still allowed.
        suspicious_allows = [
            c
            for c in missed
            if c.features.get("suspicious_token_hits", 0) > 0
            or c.features.get("unbalanced_delimiters", 0) > 2
        ][:5]
        focus_ids = ", ".join(c.sample_id for c in suspicious_allows) or "(see FN count)"

        rule_snippet = (
            "# Suggested additions to RuleConfig.blocked_body_substrings / path markers\n"
            "# (review before merging — synthetic markers only)\n"
            'BLOCKED_BODY_EXTRA = (\n'
            '    "union select",\n'
            '    "drop table",\n'
            ')\n'
            'BLOCKED_PATH_EXTRA = (\n'
            '    "../",\n'
            '    "<script",\n'
            ')\n'
        )
        diff = (
            "--- a/anti_ai_hacker/defender/rules.py\n"
            "+++ b/anti_ai_hacker/defender/rules.py\n"
            "@@ RuleConfig @@\n"
            "-    max_unbalanced_delimiters: int = 1\n"
            "+    max_unbalanced_delimiters: int = 0\n"
            "-    marker_score: float = 0.9\n"
            "+    marker_score: float = 0.95\n"
        )
        return ImprovementProposal(
            proposal_id=f"{base_id}-missed",
            title="Tighten malformed / marker heuristics for slip-throughs",
            rationale=(
                f"{metrics.slipped_through} attack-like samples were allowed "
                f"(detection_rate={metrics.detection_rate:.2%}). "
                f"Review samples: {focus_ids}."
            ),
            suggested_diff=diff,
            new_rule_snippet=rule_snippet,
            threshold_adjustments={
                "max_unbalanced_delimiters": 0.0,
                "marker_score": 0.95,
            },
        )

    def _false_positive_proposal(
        self, base_id: str, metrics: EvaluationMetrics
    ) -> ImprovementProposal:
        diff = (
            "--- a/anti_ai_hacker/defender/rules.py\n"
            "+++ b/anti_ai_hacker/defender/rules.py\n"
            "@@ RuleConfig @@\n"
            "-    block_threshold: float = 0.5\n"
            "+    block_threshold: float = 0.65\n"
            "-    rate_limit_per_window: int = 20\n"
            "+    rate_limit_per_window: int = 30\n"
        )
        return ImprovementProposal(
            proposal_id=f"{base_id}-fpr",
            title="Raise block threshold to reduce false positives",
            rationale=(
                f"False positive rate is {metrics.false_positive_rate:.2%} "
                f"({metrics.false_positives} benign blocked). "
                "Consider a higher combined score threshold and a looser rate limit."
            ),
            suggested_diff=diff,
            new_rule_snippet=(
                "ADJUSTMENTS = {\n"
                '    "block_threshold": 0.65,\n'
                '    "rate_limit_per_window": 30,\n'
                "}\n"
            ),
            threshold_adjustments={
                "block_threshold": 0.65,
                "rate_limit_per_window": 30.0,
            },
        )

    def _threshold_proposal(
        self, base_id: str, metrics: EvaluationMetrics
    ) -> ImprovementProposal:
        diff = (
            "--- a/anti_ai_hacker/defender/rules.py\n"
            "+++ b/anti_ai_hacker/defender/rules.py\n"
            "@@ RuleConfig @@\n"
            "-    block_threshold: float = 0.5\n"
            "+    block_threshold: float = 0.4\n"
            "@@ score_weights @@\n"
            '-            "heuristic_hit": 0.7,\n'
            '-            "anomaly": 0.3,\n'
            '+            "heuristic_hit": 0.8,\n'
            '+            "anomaly": 0.2,\n'
        )
        return ImprovementProposal(
            proposal_id=f"{base_id}-recall",
            title="Bias scoring toward heuristics to lift detection rate",
            rationale=(
                f"Detection rate {metrics.detection_rate:.2%} is below 90%. "
                "Weight heuristic markers higher and lower the block threshold slightly."
            ),
            suggested_diff=diff,
            new_rule_snippet=(
                "SCORE_WEIGHTS = {\n"
                '    "heuristic_hit": 0.8,\n'
                '    "anomaly": 0.2,\n'
                "}\n"
                "BLOCK_THRESHOLD = 0.4\n"
            ),
            threshold_adjustments={
                "block_threshold": 0.4,
                "heuristic_hit_weight": 0.8,
                "anomaly_weight": 0.2,
            },
        )

    def _maintain_proposal(
        self, base_id: str, metrics: EvaluationMetrics
    ) -> ImprovementProposal:
        return ImprovementProposal(
            proposal_id=f"{base_id}-ok",
            title="No urgent rule changes — continue monitoring",
            rationale=(
                f"Metrics look healthy (detection={metrics.detection_rate:.2%}, "
                f"FPR={metrics.false_positive_rate:.2%}, slipped={metrics.slipped_through}). "
                "Keep current thresholds; expand synthetic scenarios in a later round."
            ),
            suggested_diff="# No diff suggested.\n",
            new_rule_snippet="# No new rules suggested.\n",
            threshold_adjustments={},
        )

    def _render_markdown(
        self, proposal: ImprovementProposal, metrics: EvaluationMetrics
    ) -> str:
        return (
            f"# Proposal: {proposal.title}\n\n"
            f"- **ID:** `{proposal.proposal_id}`\n"
            f"- **Auto-apply:** `false` (human review required)\n\n"
            f"## Rationale\n\n{proposal.rationale}\n\n"
            f"## Metrics snapshot\n\n```json\n"
            f"{json.dumps(metrics.as_dict(), indent=2)}\n```\n\n"
            f"## Suggested threshold adjustments\n\n```json\n"
            f"{json.dumps(proposal.threshold_adjustments, indent=2)}\n```\n\n"
            f"## Suggested diff\n\n```diff\n{proposal.suggested_diff}```\n\n"
            f"## New rule snippet\n\n```python\n{proposal.new_rule_snippet}```\n"
        )
