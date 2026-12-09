"""CLI: python -m anti_ai_hacker.bots [--once|--research-once|--update-once]"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from anti_ai_hacker.bots.paths import (
    feedback_actions_path,
    miss_research_queue_path,
    miss_telemetry_path,
    quarantine_dir,
    research_log_path,
    update_log_path,
)
from anti_ai_hacker.bots.research_bot import run_research_once
from anti_ai_hacker.bots.scheduler import BotScheduler, windows_task_xml_hint
from anti_ai_hacker.bots.update_bot import run_update_once
from anti_ai_hacker.intelligence.grok_client import grok_available
from anti_ai_hacker.ui.miss_consent import load_miss_consent, miss_consent_path
from anti_ai_hacker.ui.miss_telemetry import export_pending_json, pending_miss_telemetry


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
            "Print pending miss/FP/FN/error/version-mismatch JSON for research "
            "intake (local file only; not auto-uploaded)"
        ),
    )
    parser.add_argument(
        "--process-feedback",
        action="store_true",
        help=(
            "Ingest research-eligible pending telemetry: classify, version-sync "
            "or error proposals, honor local-mirror gate (no network upload)"
        ),
    )
    parser.add_argument(
        "--apply-version-sync",
        action="store_true",
        help="With --process-feedback: rewrite mismatched pins via check_version_sync",
    )
    parser.add_argument(
        "--approve-remote",
        action="store_true",
        help=(
            "With --process-feedback: owner explicitly approved local-mirror "
            "vs GitHub divergence (required to auto-ship when gate blocks)"
        ),
    )
    parser.add_argument(
        "--ingest-export",
        metavar="PATH",
        help=(
            "Ingest an --export-miss-telemetry JSON file (approved rows only); "
            "implies feedback processing"
        ),
    )
    parser.add_argument(
        "--triage-miss-telemetry",
        action="store_true",
        help=(
            "Miss Telemetry Triage Bot: route pending miss/FP/FN into "
            "miss_research_queue.jsonl (no product merges)"
        ),
    )
    parser.add_argument(
        "--miss-inbox",
        metavar="PATH",
        help=(
            "With --triage-miss-telemetry: ingest Project/cloud inbox JSONL "
            "or export bundle (e.g. internal/miss-telemetry/inbox.jsonl)"
        ),
    )
    parser.add_argument(
        "--analyze-miss-telemetry",
        action="store_true",
        help=(
            "Run Grok analysis on research-eligible pending miss rows "
            "(requires XAI_API_KEY; no-op skip JSON when unset)"
        ),
    )
    parser.add_argument(
        "--analyze-intel",
        metavar="TEXT",
        help="Run Grok daytime threat-intel analysis on free text (requires XAI_API_KEY)",
    )
    parser.add_argument(
        "--no-grok",
        action="store_true",
        help="Skip optional Grok enrichment on research-once / once",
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
                    "miss_research_queue": str(miss_research_queue_path()),
                    "feedback_actions": str(feedback_actions_path()),
                    "miss_consent": str(miss_consent_path()),
                    "miss_research_consented": consent.research_eligible,
                    "miss_consent_decision": consent.decision,
                    "quarantine": str(quarantine_dir()),
                    "grok_available": grok_available(),
                    "schtasks_hint": windows_task_xml_hint(sys.executable, "."),
                },
                indent=2,
            )
        )
        return 0
    if args.export_miss_telemetry:
        print(json.dumps(export_pending_json(), indent=2))
        return 0
    if args.triage_miss_telemetry:
        from anti_ai_hacker.bots.miss_triage import (
            triage_export_bundle,
            triage_inbox,
            triage_pending_telemetry,
        )

        if args.miss_inbox:
            inbox = Path(args.miss_inbox)
            # Prefer export-bundle shape when the inbox file is a full JSON export.
            try:
                raw = inbox.read_text(encoding="utf-8").strip()
                parsed = json.loads(raw) if raw.startswith("{") else None
            except (OSError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict) and "events" in parsed:
                print(json.dumps(triage_export_bundle(parsed), indent=2))
            else:
                print(json.dumps(triage_inbox(inbox), indent=2))
        elif args.ingest_export:
            bundle = json.loads(Path(args.ingest_export).read_text(encoding="utf-8"))
            print(json.dumps(triage_export_bundle(bundle), indent=2))
        else:
            print(json.dumps(triage_pending_telemetry(), indent=2))
        return 0
    if args.ingest_export or args.process_feedback:
        from anti_ai_hacker.bots.feedback_loop import (
            ingest_export_bundle,
            process_pending_feedback,
        )

        if args.ingest_export:
            bundle = json.loads(Path(args.ingest_export).read_text(encoding="utf-8"))
            print(
                json.dumps(
                    ingest_export_bundle(
                        bundle,
                        apply_version_sync=args.apply_version_sync,
                        user_approved_remote=args.approve_remote,
                    ),
                    indent=2,
                )
            )
        else:
            print(
                json.dumps(
                    process_pending_feedback(
                        apply_version_sync=args.apply_version_sync,
                        user_approved_remote=args.approve_remote,
                    ),
                    indent=2,
                )
            )
        return 0
    if args.analyze_miss_telemetry:
        from anti_ai_hacker.intelligence.miss_analysis import analyze_miss_rows

        rows = pending_miss_telemetry(research_eligible_only=True)
        print(json.dumps(analyze_miss_rows(rows), indent=2))
        return 0
    if args.analyze_intel is not None:
        from anti_ai_hacker.intelligence.research_analysis import analyze_threat_intel

        print(json.dumps(analyze_threat_intel(args.analyze_intel), indent=2))
        return 0

    use_grok = not args.no_grok
    if args.research_once or args.once:
        print(json.dumps(run_research_once(use_grok=use_grok), indent=2))
    if args.update_once or args.once:
        print(json.dumps(run_update_once(), indent=2))
    if args.once:
        # Feedback ingest rides with the daily cycle when consented rows exist.
        from anti_ai_hacker.bots.feedback_loop import process_pending_feedback
        from anti_ai_hacker.bots.miss_triage import triage_pending_telemetry

        print(
            json.dumps(
                process_pending_feedback(
                    apply_version_sync=args.apply_version_sync,
                    user_approved_remote=args.approve_remote,
                ),
                indent=2,
            )
        )
        # Idempotent export → research-queue pass for miss/FP/FN.
        print(json.dumps(triage_pending_telemetry(), indent=2))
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
