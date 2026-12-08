"""
Daily threat-research bot.

High-level public pattern research → synthetic stand-ins for unknown patterns →
proposal drafts → append-only research log. No real exploits.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from anti_ai_hacker.bots.catalog import BUILTIN_PATTERN_IDS, CANDIDATE_PATTERNS, CatalogEntry
from anti_ai_hacker.bots.dynamic_patterns import known_pattern_ids, save_pattern
from anti_ai_hacker.bots.paths import research_log_path
from anti_ai_hacker.improvement.proposer import ImprovementProposer
from anti_ai_hacker.models import EvaluationMetrics, PatternMetrics


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def known_simulator_patterns() -> set[str]:
    return set(BUILTIN_PATTERN_IDS) | known_pattern_ids()


def next_candidate(known: set[str] | None = None) -> CatalogEntry | None:
    known = known if known is not None else known_simulator_patterns()
    for entry in CANDIDATE_PATTERNS:
        if entry.pattern_id not in known:
            return entry
    return None


def _draft_proposal(entry: CatalogEntry, proposals_dir: Path) -> dict[str, Any]:
    """Use the improvement module shape to draft reviewable rule text."""
    # Minimal metrics stub so proposer can write a pattern-specific proposal file.
    pattern_metrics = PatternMetrics(
        pattern=entry.pattern_id,
        total=1,
        attack_like=1,
        benign=0,
        blocked_attack_like=0,
        slipped_through=1,
        false_positives=0,
        detection_rate=0.0,
        false_positive_rate=0.0,
    )
    metrics = EvaluationMetrics(
        total=1,
        true_positives=0,
        false_positives=0,
        true_negatives=0,
        false_negatives=1,
        blocked=0,
        slipped_through=1,
        false_positive_rate=0.0,
        detection_rate=0.0,
        precision=0.0,
        by_pattern=(pattern_metrics,),
    )
    proposer = ImprovementProposer(output_dir=proposals_dir)
    proposals = proposer.propose(metrics, round_index=0)
    # Also write an explicit rule draft next to proposals.
    draft = {
        "pattern_id": entry.pattern_id,
        "blocked_body_substrings": list(entry.suggested_body_markers),
        "blocked_path_substrings": list(entry.suggested_path_markers),
        "references": [{"title": t, "url": u} for t, u in entry.references],
        "auto_apply": False,
        "note": "Drafted by research bot for update bot / human review",
    }
    draft_path = proposals_dir / f"research-{entry.pattern_id}-rules.json"
    draft_path.write_text(json.dumps(draft, indent=2) + "\n", encoding="utf-8")
    return {
        "proposal_files": [p.output_path for p in proposals],
        "rule_draft_path": str(draft_path),
        "suggested_body_markers": list(entry.suggested_body_markers),
        "suggested_path_markers": list(entry.suggested_path_markers),
    }


def run_research_once(
    *,
    proposals_dir: Path | None = None,
    log_path: Path | None = None,
    use_grok: bool = True,
) -> dict[str, Any]:
    """
    One research cycle: pick a catalog candidate not yet in the simulator,
    add a synthetic stand-in + proposal draft, append the research log.

    When ``XAI_API_KEY`` is set and ``use_grok`` is true, optionally enrich the
    candidate with a Grok analysis pass (synthetic markers only). Catalog work
    still completes if the key is missing or the API fails.
    """
    log_path = log_path or research_log_path()
    proposals_dir = proposals_dir or (log_path.parent.parent / "proposals")
    proposals_dir.mkdir(parents=True, exist_ok=True)

    known = known_simulator_patterns()
    entry = next_candidate(known)
    record: dict[str, Any] = {
        "ts": _utc_now(),
        "bot": "research",
        "new_pattern_added": False,
        "pattern_id": None,
        "message": "No new public AI-pattern stand-ins to add",
        "known_patterns": sorted(known),
        "processed_by_update": False,
        "grok_analysis": None,
    }

    if entry is None:
        _append_jsonl(log_path, record)
        return record

    body_markers = list(entry.suggested_body_markers)
    path_markers = list(entry.suggested_path_markers)
    grok_analysis: dict[str, Any] | None = None
    if use_grok:
        from anti_ai_hacker.intelligence.research_analysis import enrich_catalog_candidate

        grok_analysis = enrich_catalog_candidate(
            pattern_id=entry.pattern_id,
            title=entry.title,
            summary=entry.summary,
            references=[{"title": t, "url": u} for t, u in entry.references],
        )
        if grok_analysis and not grok_analysis.get("skipped"):
            for marker in grok_analysis.get("suggested_body_markers") or []:
                if isinstance(marker, str) and marker and marker not in body_markers:
                    body_markers.append(marker)
            for marker in grok_analysis.get("suggested_path_markers") or []:
                if isinstance(marker, str) and marker and marker not in path_markers:
                    path_markers.append(marker)

    spec = {
        "pattern_id": entry.pattern_id,
        "title": entry.title,
        "summary": entry.summary,
        "references": [{"title": t, "url": u} for t, u in entry.references],
        "method": entry.method,
        "path": entry.path,
        "body": entry.body,
        "headers": entry.headers,
        "scenario": entry.pattern_id,
        "suggested_body_markers": body_markers,
        "suggested_path_markers": path_markers,
        "safety": "synthetic non-functional stand-in only",
    }
    pattern_path = save_pattern(spec, into_app_data=True)
    draft = _draft_proposal(entry, proposals_dir)

    record.update(
        {
            "new_pattern_added": True,
            "pattern_id": entry.pattern_id,
            "title": entry.title,
            "pattern_file": str(pattern_path),
            "message": f"Added synthetic stand-in for `{entry.pattern_id}`",
            "references": spec["references"],
            "proposed_rules": draft,
            "grok_analysis": grok_analysis,
        }
    )
    _append_jsonl(log_path, record)
    return record


def iter_research_log(log_path: Path | None = None) -> list[dict[str, Any]]:
    path = log_path or research_log_path()
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def pending_new_patterns(log_path: Path | None = None) -> list[dict[str, Any]]:
    return [
        row
        for row in iter_research_log(log_path)
        if row.get("new_pattern_added") and not row.get("processed_by_update")
    ]


def mark_processed(ts: str, log_path: Path | None = None) -> None:
    """Rewrite research log marking a record processed_by_update=true."""
    path = log_path or research_log_path()
    rows = iter_research_log(path)
    out: list[str] = []
    for row in rows:
        if row.get("ts") == ts and row.get("new_pattern_added"):
            row = dict(row)
            row["processed_by_update"] = True
        out.append(json.dumps(row))
    path.write_text("\n".join(out) + ("\n" if out else ""), encoding="utf-8")


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")
