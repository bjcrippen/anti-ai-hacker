"""Defense-team feed: fired canaries → rule-building records.

Writes JSON + JSONL under ``tools/sim_attack/feed/`` (stable path) so AI
defense teams can consume harness output when authoring detection rules.

Safety: documents **synthetic** markers and recommended *rule shapes* only.
Does not emit exploit code, payloads, or live attack procedures.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from anti_ai_hacker.ui.live_monitor import LiveFinding
from tools.sim_attack.canary_fixtures import (
    SIM_CANARY_TAG,
    TARGET_PRODUCT,
    TARGET_TAG,
    SimAttackBatch,
)
from tools.sim_attack.runner import SimAttackResult

FEED_DIR = Path(__file__).resolve().parent / "feed"
FEED_SCHEMA_VERSION = 1
DEFAULT_JSON_NAME = "latest.json"
DEFAULT_JSONL_NAME = "latest.jsonl"

# Map LiveThreatMonitor categories → recommended rule-shape sketches.
_RULE_SHAPES: dict[str, dict[str, str]] = {
    "process": {
        "kind": "process_cmdline_substring",
        "sketch": (
            "Detect process command lines containing the matched marker "
            "(token-boundary for process names; substring for UA/canary/"
            "intent-id combos). Scope to hosts running Anti AI Hacker."
        ),
    },
    "file": {
        "kind": "file_create_or_mtime",
        "sketch": (
            "Detect create/mtime of paths matching IOC basename, prefix, "
            "regex, or path-substring markers under watched trees "
            "(including AntiAIHacker-shaped install paths)."
        ),
    },
    "network": {
        "kind": "local_listen_or_host_ref",
        "sketch": (
            "Detect local LISTEN on AI / malicious-console / noisy ports "
            "(with required process co-signals where packs say so), or "
            "process cmdline references to malicious/inventory API hosts. "
            "Do not treat inert hostname substrings as live C2."
        ),
    },
}


@dataclass(frozen=True)
class DefenseFeedPaths:
    directory: Path
    json_path: Path
    jsonl_path: Path


def default_feed_paths(directory: Path | None = None) -> DefenseFeedPaths:
    root = directory or FEED_DIR
    return DefenseFeedPaths(
        directory=root,
        json_path=root / DEFAULT_JSON_NAME,
        jsonl_path=root / DEFAULT_JSONL_NAME,
    )


def _finding_record(
    finding: LiveFinding,
    *,
    pack_ids: tuple[str, ...],
) -> dict[str, Any]:
    shape = _RULE_SHAPES.get(
        finding.category,
        {
            "kind": "unknown",
            "sketch": "Review LiveThreatMonitor category handlers.",
        },
    )
    return {
        "category": finding.category,
        "matched_marker": finding.source,
        "detail": finding.detail,
        "pack_ids": list(pack_ids),
        "recommended_rule": {
            "shape": shape["kind"],
            "guidance": shape["sketch"],
            "example_match": finding.source,
            "target_product": TARGET_PRODUCT,
        },
    }


def build_defense_feed(
    result: SimAttackResult,
    batch: SimAttackBatch,
) -> dict[str, Any]:
    """Assemble a single defense-facing document for one harness run."""
    fired = [_finding_record(f, pack_ids=result.pack_ids) for f in result.findings]
    return {
        "schema_version": FEED_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "safety": "synthetic canary markers only; no live exploits / C2",
        "sim_tag": SIM_CANARY_TAG,
        "target": {
            "product": batch.target_product,
            "tag": batch.target_tag,
            "how": (
                "Harness injects benign process/file/port fixtures into "
                "LiveThreatMonitor as if probing the Anti AI Hacker live app "
                "under test. Process fixtures use target tag "
                f"'{TARGET_TAG}' (not product-name substrings) so "
                "SELF_PROCESS_MARKERS do not suppress detections; file "
                "fixtures may live under an AntiAIHacker-shaped path tree."
            ),
        },
        "run": {
            "batch": result.batch_name,
            "ok": result.ok,
            "live_hit_count": result.live_hit_count,
            "hits_by_category": dict(result.hits_by_category),
            "pack_ids": list(result.pack_ids),
            "fixture_kinds": list(batch.fixture_kinds),
        },
        "fired_canaries": fired,
        "fixture_summary": {
            "process_command_count": len(batch.process_commands),
            "file_path_count": len(batch.file_snapshot),
            "injected_network_finding_count": len(batch.network_findings),
        },
    }


def feed_to_jsonl_lines(feed: dict[str, Any]) -> list[str]:
    """One JSONL object per fired canary, plus a run header line."""
    header = {
        "record_type": "run_header",
        "schema_version": feed["schema_version"],
        "generated_at": feed["generated_at"],
        "sim_tag": feed["sim_tag"],
        "target": feed["target"],
        "run": feed["run"],
        "safety": feed["safety"],
    }
    lines = [json.dumps(header, sort_keys=True)]
    for item in feed["fired_canaries"]:
        lines.append(
            json.dumps(
                {
                    "record_type": "fired_canary",
                    "schema_version": feed["schema_version"],
                    "generated_at": feed["generated_at"],
                    "sim_tag": feed["sim_tag"],
                    "target_product": feed["target"]["product"],
                    "target_tag": feed["target"]["tag"],
                    "batch": feed["run"]["batch"],
                    **item,
                },
                sort_keys=True,
            )
        )
    return lines


def write_defense_feed(
    result: SimAttackResult,
    batch: SimAttackBatch,
    *,
    directory: Path | None = None,
) -> DefenseFeedPaths:
    """Write ``latest.json`` + ``latest.jsonl`` under the stable feed path."""
    paths = default_feed_paths(directory)
    paths.directory.mkdir(parents=True, exist_ok=True)
    feed = build_defense_feed(result, batch)
    paths.json_path.write_text(
        json.dumps(feed, indent=2) + "\n", encoding="utf-8"
    )
    paths.jsonl_path.write_text(
        "\n".join(feed_to_jsonl_lines(feed)) + "\n", encoding="utf-8"
    )
    return paths
