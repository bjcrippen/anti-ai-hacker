"""CLI: python -m anti_ai_hacker.bots [--once|--research-once|--update-once]"""

from __future__ import annotations

import argparse
import json
import sys

from anti_ai_hacker.bots.paths import research_log_path, update_log_path, x_credentials_path
from anti_ai_hacker.bots.research_bot import run_research_once
from anti_ai_hacker.bots.scheduler import BotScheduler, windows_task_xml_hint
from anti_ai_hacker.bots.toggles import load_toggles
from anti_ai_hacker.bots.update_bot import run_update_once
from anti_ai_hacker.bots.x_poster import write_credentials_template


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="anti-ai-hacker-bots")
    parser.add_argument("--once", action="store_true", help="Run one research+update cycle")
    parser.add_argument("--research-once", action="store_true")
    parser.add_argument("--update-once", action="store_true")
    parser.add_argument(
        "--loop",
        action="store_true",
        help="Run 24h loop (respects tray toggles; for service use enable toggles first)",
    )
    parser.add_argument(
        "--interval-hours",
        type=float,
        default=24.0,
        help="Loop interval hours (default 24)",
    )
    parser.add_argument(
        "--write-x-template",
        action="store_true",
        help="Write empty x_credentials.json template",
    )
    parser.add_argument(
        "--print-paths",
        action="store_true",
        help="Print log/credential paths and exit",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Ignore toggles for --once / --research-once / --update-once",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.print_paths:
        print(json.dumps(
            {
                "research_log": str(research_log_path()),
                "update_log": str(update_log_path()),
                "x_credentials": str(x_credentials_path()),
                "toggles": load_toggles().to_dict(),
                "schtasks_hint": windows_task_xml_hint(sys.executable, "."),
            },
            indent=2,
        ))
        return 0
    if args.write_x_template:
        path = write_credentials_template()
        print(f"Wrote {path}")
        return 0

    toggles = load_toggles()
    if args.research_once or args.once:
        if args.force or toggles.research_bot or args.research_once:
            print(json.dumps(run_research_once(), indent=2))
        else:
            print(json.dumps({"skipped": True, "reason": "research_bot toggle OFF"}, indent=2))
    if args.update_once or args.once:
        if args.force or toggles.update_bot or args.update_once:
            print(json.dumps(run_update_once(), indent=2))
        else:
            print(json.dumps({"skipped": True, "reason": "update_bot toggle OFF"}, indent=2))
    if args.loop:
        # For CLI loop, temporarily treat as enabled when --force.
        if args.force:
            from anti_ai_hacker.bots.toggles import BotToggles, save_toggles

            save_toggles(BotToggles(research_bot=True, update_bot=True, x_posting=toggles.x_posting))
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
