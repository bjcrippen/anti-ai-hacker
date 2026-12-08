"""CLI: python -m anti_ai_hacker.bots [--once|--research-once|--update-once]"""

from __future__ import annotations

import argparse
import json
import sys

from anti_ai_hacker.bots.paths import (
    miss_telemetry_path,
    research_log_path,
    update_log_path,
)
from anti_ai_hacker.bots.research_bot import run_research_once
from anti_ai_hacker.bots.scheduler import BotScheduler, windows_task_xml_hint
from anti_ai_hacker.bots.update_bot import run_update_once
from anti_ai_hacker.ui.miss_consent import load_miss_consent, miss_consent_path
from anti_ai_hacker.ui.miss_telemetry import export_pending_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="anti-ai-hacker-bots")
    parser.add_argument("--once", action="store_true", help="Run one research+update cycle")
    parser.add_argument("--research-once", action="store_true")
    parser.add_argument("--update-once", action="store_true")
    parser.add_argument(
        "--loop",
        action="store_true",
        help="Run 24h loop (research + update always on)",
    )
    parser.add_argument(
        "--interval-hours",
        type=float,
        default=24.0,
        help="Loop interval hours (default 24)",
    )
    parser.add_argument(
        "--print-paths",
        action="store_true",
        help="Print log paths and exit",
    )
    parser.add_argument(
        "--export-miss-telemetry",
        action="store_true",
        help=(
            "Print pending miss/FP/FN JSON for research intake "
            "(local file only; not auto-uploaded)"
        ),
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Accepted for compatibility; bots are always on",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.print_paths:
        consent = load_miss_consent()
        print(
            json.dumps(
                {
                    "research_log": str(research_log_path()),
                    "update_log": str(update_log_path()),
                    "miss_telemetry": str(miss_telemetry_path()),
                    "miss_consent": str(miss_consent_path()),
                    "miss_research_consented": consent.research_eligible,
                    "miss_consent_decision": consent.decision,
                    "schtasks_hint": windows_task_xml_hint(sys.executable, "."),
                },
                indent=2,
            )
        )
        return 0
    if args.export_miss_telemetry:
        print(json.dumps(export_pending_json(), indent=2))
        return 0

    if args.research_once or args.once:
        print(json.dumps(run_research_once(), indent=2))
    if args.update_once or args.once:
        print(json.dumps(run_update_once(), indent=2))
    if args.loop:
        scheduler = BotScheduler(interval_sec=max(60.0, args.interval_hours * 3600))
        print("Starting bot loop; Ctrl+C to stop")
        scheduler.start()
        try:
            while True:
                time_sleep = __import__("time")
                time_sleep.sleep(3600)
        except KeyboardInterrupt:
            scheduler.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
