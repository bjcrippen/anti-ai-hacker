"""CLI entry: simulate → evaluate → propose improvements → repeat."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from anti_ai_hacker import __version__
from anti_ai_hacker.defender import Defender
from anti_ai_hacker.evaluation import EvaluationLoop
from anti_ai_hacker.improvement import ImprovementProposer
from anti_ai_hacker.simulation import SimulationHarness


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="anti-ai-hacker",
        description=(
            "Anti AI Hacker — synthetic simulate → evaluate → propose "
            "(proposals are review-only; never auto-applied)."
        ),
    )
    parser.add_argument(
        "--rounds",
        type=int,
        default=1,
        help="Number of simulate/evaluate/propose cycles (default: 1)",
    )
    parser.add_argument(
        "--proposals-dir",
        type=Path,
        default=Path("proposals"),
        help="Directory for human-reviewable proposal files",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary to stdout",
    )
    parser.add_argument(
        "--list-scenarios",
        action="store_true",
        help="List synthetic simulation scenarios and exit",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _print_pattern_table(metrics) -> None:
    print("  Per-pattern detection:")
    print(
        f"    {'pattern':<28} {'atk':>4} {'block':>5} {'slip':>4} {'detect':>8} {'FPR':>7}"
    )
    for p in metrics.by_pattern:
        if p.attack_like == 0 and p.false_positives == 0 and p.pattern == "benign":
            # Still show benign FPR row briefly.
            print(
                f"    {p.pattern:<28} {p.attack_like:>4} {p.blocked_attack_like:>5} "
                f"{p.slipped_through:>4} {p.detection_rate:>7.0%} {p.false_positive_rate:>7.0%}"
            )
            continue
        if p.attack_like == 0 and p.false_positives == 0:
            continue
        print(
            f"    {p.pattern:<28} {p.attack_like:>4} {p.blocked_attack_like:>5} "
            f"{p.slipped_through:>4} {p.detection_rate:>7.0%} {p.false_positive_rate:>7.0%}"
        )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_scenarios:
        for line in SimulationHarness().describe_scenarios():
            print(f"- {line}")
        return 0

    loop = EvaluationLoop(defender=Defender())
    proposer = ImprovementProposer(output_dir=args.proposals_dir)
    summary: list[dict] = []

    print(f"Anti AI Hacker v{__version__}")
    print("Safety: synthetic test inputs only; proposals are review-only.\n")

    for result in loop.run(rounds=args.rounds):
        metrics = result.metrics
        proposals = proposer.propose(
            metrics,
            samples_by_id=result.samples_by_id,
            round_index=result.round_index,
        )
        round_info = {
            "round": result.round_index,
            "batch": result.batch_name,
            "metrics": metrics.as_dict(),
            "proposals": [
                {
                    "id": p.proposal_id,
                    "title": p.title,
                    "path": p.output_path,
                    "auto_apply": False,
                }
                for p in proposals
            ],
        }
        summary.append(round_info)

        if not args.json:
            print(f"=== Round {result.round_index} ({result.batch_name}) ===")
            print(
                f"  total={metrics.total}  blocked={metrics.blocked}  "
                f"slipped_through={metrics.slipped_through}  "
                f"FPR={metrics.false_positive_rate:.2%}  "
                f"detection={metrics.detection_rate:.2%}"
            )
            _print_pattern_table(metrics)
            print("  Proposals (NOT applied):")
            for p in proposals:
                print(f"    - {p.title}")
                print(f"      file: {p.output_path}")
            print()

    if args.json:
        json.dump({"rounds": summary, "auto_apply": False}, sys.stdout, indent=2)
        print()
    else:
        print(
            f"Done. Review proposal files under {args.proposals_dir}/ "
            "before changing defender rules."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
