"""CLI: python -m tools.sim_attack

Emits synthetic live-signature canaries and feeds LiveThreatMonitor inject
hooks so developers can see detections fire in one command.
"""

from __future__ import annotations

import argparse
import sys

from tools.sim_attack.canary_fixtures import build_canary_batch
from tools.sim_attack.runner import dumps_json, format_human_report, run_sim_attack


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.sim_attack",
        description=(
            "Simulated attack harness — synthetic canary markers only. "
            "Exercises LiveThreatMonitor inject paths against offline "
            "live_signatures packs. No Daybreak Red access required."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON (fixtures + detections)",
    )
    parser.add_argument(
        "--list-fixtures",
        action="store_true",
        help="Print planned canary fixtures and exit (no monitor run)",
    )
    parser.add_argument(
        "--dump-fixtures",
        action="store_true",
        help="With --json / --list-fixtures, include fixture payload",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    batch = build_canary_batch(refresh=True)

    if args.list_fixtures:
        if args.json or args.dump_fixtures:
            import json

            print(json.dumps(batch.as_dict(), indent=2))
        else:
            print(f"Batch: {batch.name}")
            print(f"Packs: {', '.join(batch.pack_ids)}")
            print("Process command fixtures:")
            for cmd in batch.process_commands:
                print(f"  - {cmd}")
            print("File snapshot fixtures:")
            for path in batch.file_snapshot:
                print(f"  - {path}")
            print("Network finding fixtures:")
            for finding in batch.network_findings:
                print(f"  - [{finding.category}] {finding.source}: {finding.detail}")
            for note in batch.notes:
                print(f"Note: {note}")
        return 0

    result = run_sim_attack(batch)
    if args.json:
        sys.stdout.write(dumps_json(result, batch))
    else:
        sys.stdout.write(format_human_report(result, batch))

    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
