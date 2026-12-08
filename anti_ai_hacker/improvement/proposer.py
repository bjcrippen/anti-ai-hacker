"""Propose concrete defender changes from evaluation results — review only."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from anti_ai_hacker.models import (
    EvaluationMetrics,
    ImprovementProposal,
    PatternMetrics,
    TrafficSample,
    Verdict,
)

# Suggested rule additions when a given AI/classic pattern slips through.
# Synthetic markers only — for human review, never auto-applied.
_PATTERN_RULE_SUGGESTIONS: dict[str, dict[str, object]] = {
    "prompt_injection": {
        "title": "Add prompt-injection stand-in markers",
        "body": (
            "hidden_instruction_marker",
            "disclose_system_prompt_placeholder",
            "jailbreak_style_marker",
        ),
        "path": (),
        "ua": (),
        "thresholds": {"marker_score": 0.95},
    },
    "ai_phishing": {
        "title": "Add AI-phishing pretext stand-in markers",
        "body": (
            "urgent_verify_account_placeholder",
            "ai_polished_pretext_marker",
            "sign_in_to_view_placeholder",
            "ai_obfuscated_svg_phishing_marker",
        ),
        "path": ("/mail/inbound",),
        "ua": (),
        "thresholds": {},
    },
    "model_poisoning_probe": {
        "title": "Add model-poisoning probe stand-in markers",
        "body": (
            "trigger_token_placeholder",
            "poisoning_probe_marker",
            "label_flip_probe_marker",
        ),
        "path": ("/ml/train/upload", "/ml/finetune/batch"),
        "ua": (),
        "thresholds": {},
    },
    "vuln_scan_bot": {
        "title": "Tighten recon-bot path and rate rules",
        "body": (),
        "path": ("/actuator/health", "/server-status", "/debug/vars"),
        "ua": ("synth-recon-bot/",),
        "thresholds": {"rate_limit_per_window": 15.0},
    },
    "llm_fuzz_campaign": {
        "title": "Tighten LLM-fuzz mutation shape rules",
        "body": ("fuzz_mutation_placeholder",),
        "path": (),
        "ua": ("synth-llm-fuzzer/",),
        "thresholds": {
            "max_unbalanced_delimiters": 0.0,
            "rate_limit_per_window": 15.0,
        },
    },
    "classic_injection_marker": {
        "title": "Expand classic injection-style markers",
        "body": ("union select", "drop table"),
        "path": ("../", "<script"),
        "ua": (),
        "thresholds": {},
    },
    "malformed_payload": {
        "title": "Tighten malformed payload heuristics",
        "body": (),
        "path": (),
        "ua": (),
        "thresholds": {"max_unbalanced_delimiters": 0.0, "marker_score": 0.95},
    },
    "rate_spike": {
        "title": "Lower rate-spike window limit",
        "body": (),
        "path": (),
        "ua": (),
        "thresholds": {"rate_limit_per_window": 15.0},
    },
    "unusual_method": {
        "title": "Keep unusual HTTP methods blocked",
        "body": (),
        "path": (),
        "ua": (),
        "thresholds": {},
    },
}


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
        samples_by_id: dict[str, TrafficSample] | None = None,
        round_index: int = 1,
    ) -> list[ImprovementProposal]:
        proposals: list[ImprovementProposal] = []
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base_id = f"r{round_index}-{stamp}"

        slipped = metrics.slipped_patterns()
        for pattern_metrics in slipped:
            # Skip benign-only buckets (no attack-like slips).
            if pattern_metrics.pattern == "benign" or pattern_metrics.slipped_through == 0:
                continue
            proposals.append(
                self._pattern_slip_proposal(
                    base_id,
                    pattern_metrics,
                    metrics,
                    samples_by_id or {},
                )
            )

        if metrics.false_positive_rate > 0.05:
            proposals.append(self._false_positive_proposal(base_id, metrics))
        if metrics.detection_rate < 0.9 and not slipped:
            proposals.append(self._threshold_proposal(base_id, metrics))
        if not proposals:
            proposals.append(self._maintain_proposal(base_id, metrics))

        self.output_dir.mkdir(parents=True, exist_ok=True)
        written: list[ImprovementProposal] = []
        for proposal in proposals:
            path = self.output_dir / f"{proposal.proposal_id}.md"
            path.write_text(self._render_markdown(proposal, metrics), encoding="utf-8")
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

    def _pattern_slip_proposal(
        self,
        base_id: str,
        pattern_metrics: PatternMetrics,
        metrics: EvaluationMetrics,
        samples_by_id: dict[str, TrafficSample],
    ) -> ImprovementProposal:
        pattern = pattern_metrics.pattern
        hint = _PATTERN_RULE_SUGGESTIONS.get(pattern, {})
        title = str(hint.get("title") or f"Add defender coverage for pattern `{pattern}`")
        body_extra = tuple(hint.get("body") or ())
        path_extra = tuple(hint.get("path") or ())
        ua_extra = tuple(hint.get("ua") or ())
        thresholds = dict(hint.get("thresholds") or {})  # type: ignore[arg-type]

        slip_ids = [
            sid
            for sid, sample in samples_by_id.items()
            if sample.pattern == pattern and sample.label.value == "attack_like"
        ]
        # Prefer ids known to be allowed if classifications are available.
        if metrics.details and samples_by_id:
            allowed = {c.sample_id for c in metrics.details if c.verdict == Verdict.ALLOW}
            slip_ids = [sid for sid in slip_ids if sid in allowed]
        focus = ", ".join(slip_ids[:5]) or f"{pattern_metrics.slipped_through} samples"

        body_lines = "".join(f'    "{m}",\n' for m in body_extra) or "    # (none)\n"
        path_lines = "".join(f'    "{m}",\n' for m in path_extra) or "    # (none)\n"
        ua_lines = "".join(f'    "{m}",\n' for m in ua_extra) or "    # (none)\n"

        rule_snippet = (
            f"# Review-only suggestions for pattern `{pattern}`\n"
            f"# See docs/ai-attack-patterns.md for public references.\n"
            f"BLOCKED_BODY_EXTRA = (\n{body_lines})\n"
            f"BLOCKED_PATH_EXTRA = (\n{path_lines})\n"
            f"BLOCKED_UA_EXTRA = (\n{ua_lines})\n"
            f"THRESHOLDS = {json.dumps(thresholds, indent=2)}\n"
        )

        diff_lines = [
            "--- a/anti_ai_hacker/defender/rules.py",
            "+++ b/anti_ai_hacker/defender/rules.py",
            "@@ RuleConfig @@",
        ]
        for marker in body_extra:
            diff_lines.append(f'+    # suggested body marker: "{marker}"')
        for marker in path_extra:
            diff_lines.append(f'+    # suggested path marker: "{marker}"')
        for marker in ua_extra:
            diff_lines.append(f'+    # suggested ua marker: "{marker}"')
        for key, value in thresholds.items():
            diff_lines.append(f"+    # suggested {key} = {value}")
        if len(diff_lines) == 3:
            diff_lines.append("+    # review pattern coverage manually")
        diff = "\n".join(diff_lines) + "\n"

        return ImprovementProposal(
            proposal_id=f"{base_id}-{pattern}",
            title=title,
            rationale=(
                f"Pattern `{pattern}` slipped {pattern_metrics.slipped_through}/"
                f"{pattern_metrics.attack_like} attack-like samples "
                f"(detection={pattern_metrics.detection_rate:.2%}). "
                f"Review: {focus}."
            ),
            suggested_diff=diff,
            new_rule_snippet=rule_snippet,
            threshold_adjustments={k: float(v) for k, v in thresholds.items()},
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
        pattern_table = "\n".join(
            f"| `{p.pattern}` | {p.attack_like} | {p.blocked_attack_like} | "
            f"{p.slipped_through} | {p.detection_rate:.2%} |"
            for p in metrics.by_pattern
            if p.attack_like or p.false_positives
        )
        return (
            f"# Proposal: {proposal.title}\n\n"
            f"- **ID:** `{proposal.proposal_id}`\n"
            f"- **Auto-apply:** `false` (human review required)\n\n"
            f"## Rationale\n\n{proposal.rationale}\n\n"
            f"## Per-pattern snapshot\n\n"
            f"| Pattern | Attack-like | Blocked | Slipped | Detection |\n"
            f"|---------|-------------|---------|---------|----------|\n"
            f"{pattern_table}\n\n"
            f"## Metrics snapshot\n\n```json\n"
            f"{json.dumps(metrics.as_dict(), indent=2)}\n```\n\n"
            f"## Suggested threshold adjustments\n\n```json\n"
            f"{json.dumps(proposal.threshold_adjustments, indent=2)}\n```\n\n"
            f"## Suggested diff\n\n```diff\n{proposal.suggested_diff}```\n\n"
            f"## New rule snippet\n\n```python\n{proposal.new_rule_snippet}```\n"
        )
