"""CLI: python -m tools.sim_attack

Emits synthetic live-signature canaries targeting the Anti AI Hacker live app
under test, feeds LiveThreatMonitor inject hooks, and writes a defense-team
feed under tools/sim_attack/feed/.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from tools.sim_attack.canary_fixtures import build_canary_batch
from tools.sim_attack.defense_feed import write_defense_feed
from tools.sim_attack.runner import dumps_json, format_human_report, run_sim_attack


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.sim_attack",
        description=(
            "Simulated attack harness — synthetic canary markers only. "
            "Targets the Anti AI Hacker live app under test via "
            "LiveThreatMonitor inject paths. Writes a defense-team feed "
            "under tools/sim_attack/feed/. No Daybreak Red access required."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON (fixtures + detections) to stdout",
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
    parser.add_argument(
        "--feed-dir",
        type=Path,
        default=None,
        help=(
            "Directory for defense-team feed (default: tools/sim_attack/feed/). "
            "Writes latest.json + latest.jsonl."
        ),
    )
    parser.add_argument(
        "--no-feed",
        action="store_true",
        help="Skip writing the defense-team feed files",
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
            print(f"Target: {batch.target_product} (tag={batch.target_tag})")
            print(f"Packs: {', '.join(batch.pack_ids)}")
            print(f"Fixture kinds: {', '.join(batch.fixture_kinds)}")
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
    feed_note = ""
    if not args.no_feed:
        paths = write_defense_feed(result, batch, directory=args.feed_dir)
        feed_note = (
            f"Defense feed: {paths.json_path} + {paths.jsonl_path}\n"
        )

    if args.json:
        sys.stdout.write(dumps_json(result, batch))
        if feed_note:
            sys.stderr.write(feed_note)
    else:
        sys.stdout.write(format_human_report(result, batch))
        if feed_note:
            sys.stdout.write(feed_note)

    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
