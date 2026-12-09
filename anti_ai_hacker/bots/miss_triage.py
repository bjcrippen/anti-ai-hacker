"""
Miss Telemetry Triage Bot — export → research queue.

Routes consented miss / FP / FN rows from:
  * local ``miss_telemetry.jsonl`` (``--export-miss-telemetry`` / pending)
  * an export JSON bundle (``--ingest-export`` / ``--triage-miss-telemetry``)
  * Project/cloud inbox JSONL (``internal/miss-telemetry/inbox.jsonl``)

…into a durable research queue (``logs/miss_research_queue.jsonl``) plus
research note stubs under ``proposals/miss-research/``.

Does **not** merge product code. Major → out-of-cycle research track;
minor → daily 2 PM Pacific track. Error / version_mismatch stay with the
feedback loop (this bot skips them). App never phones home.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from anti_ai_hacker.bots.paths import (
    miss_research_queue_path,
    miss_telemetry_path,
)
from anti_ai_hacker.ui.miss_telemetry import pending_miss_telemetry

REPO_ROOT = Path(__file__).resolve().parents[2]

MISS_LABELS: frozenset[str] = frozenset({"miss", "false_positive", "false_negative"})

ImplementLater = Literal[
    "detection_list_addition",
    "patterns_folder_entry",
    "new_module",
    "eval_fixture_only",
    "skip",
]

QueueStatus = Literal["queued", "in_research", "done", "skipped"]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ResearchQueueItem:
    """One durable research-queue entry from a miss/FP/FN telemetry row."""

    schema_version: int
    ts: str
    bot: str
    event_id: str
    label: str
    severity: str
    build_track: str
    pipeline: str
    implement_later: list[str]
    summary: str
    detail: str
    source: str
    notes: str
    category: str
    event_kind: str
    app_version: str
    severity_reasons: list[str]
    status: QueueStatus
    note_path: str | None = None
    extras: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        if not payload.get("extras"):
            payload.pop("extras", None)
        if payload.get("note_path") is None:
            payload.pop("note_path", None)
        return payload


def suggest_implement_later(row: dict[str, Any]) -> list[str]:
    """
    Map a miss/FP/FN row to daytime-research ``implement_later`` tags.

    Conservative defaults: detection-list / patterns first; new_module only
    when notes/detail suggest a capability gap beyond markers.
    """
    label = str(row.get("label") or "")
    blob = " ".join(
        str(part)
        for part in (
            row.get("detail"),
            row.get("source"),
            row.get("notes"),
            row.get("event_kind"),
            row.get("category"),
        )
        if part
    ).lower()

    tags: list[str] = []
    if label == "false_positive":
        tags.append("detection_list_addition")
        if any(m in blob for m in ("inventory", "shadow_ai", "noisy", "benign")):
            tags.append("eval_fixture_only")
    elif label in {"miss", "false_negative"}:
        tags.append("detection_list_addition")
        if any(
            m in blob
            for m in ("artex", "webshell", "promptsteal", "mcp", "signature", "ioc")
        ):
            tags.append("patterns_folder_entry")
        if any(
            m in blob
            for m in ("new module", "capability", "no detector", "blind spot")
        ):
            tags.append("new_module")
    else:
        tags.append("skip")

    # Deduplicate preserving order.
    out: list[str] = []
    seen: set[str] = set()
    for tag in tags:
        if tag not in seen:
            seen.add(tag)
            out.append(tag)
    return out or ["detection_list_addition"]


def pipeline_for_severity(severity: str) -> str:
    if severity == "major":
        return "immediate_out_of_cycle"
    return "daily_2pm_pacific"


def _summary_for_row(row: dict[str, Any]) -> str:
    label = str(row.get("label") or "miss")
    detail = str(row.get("detail") or "").strip()
    source = str(row.get("source") or "").strip()
    severity = str(row.get("severity") or "minor")
    bits = [f"{label}/{severity}"]
    if source:
        bits.append(f"source={source}")
    if detail:
        bits.append(detail[:160])
    return " — ".join(bits)


def iter_research_queue(path: Path | None = None) -> list[dict[str, Any]]:
    target = path or miss_research_queue_path()
    if not target.is_file():
        return []
    rows: list[dict[str, Any]] = []
    try:
        text = target.read_text(encoding="utf-8")
    except OSError:
        return []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def queued_event_ids(path: Path | None = None) -> set[str]:
    return {
        str(row.get("event_id"))
        for row in iter_research_queue(path)
        if row.get("event_id")
    }


def pending_research_queue(
    path: Path | None = None,
    *,
    severity: str | None = None,
) -> list[dict[str, Any]]:
    """Unconsumed research-queue rows (status == queued)."""
    out: list[dict[str, Any]] = []
    for row in iter_research_queue(path):
        if str(row.get("status") or "") != "queued":
            continue
        if severity and row.get("severity") != severity:
            continue
        out.append(row)
    return out


def _append_queue(item: ResearchQueueItem, path: Path | None = None) -> None:
    target = path or miss_research_queue_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(item.to_dict(), ensure_ascii=False) + "\n")


def _write_research_note(
    item: ResearchQueueItem,
    row: dict[str, Any],
    notes_dir: Path,
) -> Path:
    notes_dir.mkdir(parents=True, exist_ok=True)
    path = notes_dir / f"miss-research-{item.event_id}.json"
    payload = {
        "kind": "miss_research_note",
        "event_id": item.event_id,
        "ts": item.ts,
        "label": item.label,
        "severity": item.severity,
        "build_track": item.build_track,
        "pipeline": item.pipeline,
        "implement_later": item.implement_later,
        "summary": item.summary,
        "detail": item.detail,
        "source": item.source,
        "notes": item.notes,
        "category": item.category,
        "event_kind": item.event_kind,
        "app_version": item.app_version,
        "severity_reasons": item.severity_reasons,
        "telemetry": {
            "event_ts": row.get("event_ts"),
            "extras": row.get("extras") or {},
        },
        "guidance": (
            "Daytime research / coding agents: tag findings into community "
            "threat-intel notes, open a focused detection/pattern PR, run "
            "pytest viability. Auto-merge only when green AND local-mirror "
            "authority allows. This bot does not merge product code."
        ),
        "auto_merge_on_viability": True,
        "silent_product_merge": False,
        "bot": "miss_telemetry_triage",
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def enqueue_miss_row(
    row: dict[str, Any],
    *,
    queue_path: Path | None = None,
    notes_dir: Path | None = None,
    write_note: bool = True,
    known_ids: set[str] | None = None,
) -> dict[str, Any]:
    """
    Triage one telemetry row into the research queue.

    Skips non-miss labels, non-eligible rows, and already-queued event_ids.
    Never merges product code.
    """
    label = str(row.get("label") or "")
    event_id = str(row.get("event_id") or "")
    if label not in MISS_LABELS:
        return {
            "enqueued": False,
            "reason": "not_miss_fp_fn",
            "event_id": event_id,
            "label": label,
        }
    if not row.get("research_eligible", True):
        return {
            "enqueued": False,
            "reason": "not_research_eligible",
            "event_id": event_id,
            "label": label,
        }
    if not event_id:
        return {
            "enqueued": False,
            "reason": "missing_event_id",
            "event_id": "",
            "label": label,
        }

    seen = known_ids if known_ids is not None else queued_event_ids(queue_path)
    if event_id in seen:
        return {
            "enqueued": False,
            "reason": "already_queued",
            "event_id": event_id,
            "label": label,
        }

    severity = str(row.get("severity") or "minor")
    build_track = str(row.get("build_track") or "daily_5pm")
    reasons = row.get("severity_reasons") or []
    if isinstance(reasons, tuple):
        reasons = list(reasons)
    elif not isinstance(reasons, list):
        reasons = [str(reasons)]

    item = ResearchQueueItem(
        schema_version=1,
        ts=_utc_now(),
        bot="miss_telemetry_triage",
        event_id=event_id,
        label=label,
        severity=severity,
        build_track=build_track,
        pipeline=pipeline_for_severity(severity),
        implement_later=suggest_implement_later(row),
        summary=_summary_for_row(row),
        detail=str(row.get("detail") or ""),
        source=str(row.get("source") or ""),
        notes=str(row.get("notes") or ""),
        category=str(row.get("category") or ""),
        event_kind=str(row.get("event_kind") or ""),
        app_version=str(row.get("app_version") or ""),
        severity_reasons=[str(r) for r in reasons],
        status="queued",
        extras=dict(row.get("extras") or {}),
    )

    if write_note:
        note_root = notes_dir or (REPO_ROOT / "proposals" / "miss-research")
        note_path = _write_research_note(item, row, note_root)
        item.note_path = str(note_path)

    _append_queue(item, queue_path)
    if known_ids is not None:
        known_ids.add(event_id)

    return {
        "enqueued": True,
        "reason": "queued",
        "event_id": event_id,
        "label": label,
        "severity": severity,
        "pipeline": item.pipeline,
        "implement_later": item.implement_later,
        "note_path": item.note_path,
        "item": item.to_dict(),
    }


def triage_rows(
    rows: list[dict[str, Any]],
    *,
    queue_path: Path | None = None,
    notes_dir: Path | None = None,
    write_note: bool = True,
) -> dict[str, Any]:
    """Enqueue many rows; returns a CLI-friendly summary."""
    known = queued_event_ids(queue_path)
    results: list[dict[str, Any]] = []
    for row in rows:
        results.append(
            enqueue_miss_row(
                row,
                queue_path=queue_path,
                notes_dir=notes_dir,
                write_note=write_note,
                known_ids=known,
            )
        )
    enqueued = [r for r in results if r.get("enqueued")]
    majors = [r for r in enqueued if r.get("severity") == "major"]
    minors = [r for r in enqueued if r.get("severity") == "minor"]
    return {
        "triaged_at": _utc_now(),
        "bot": "miss_telemetry_triage",
        "input_count": len(rows),
        "enqueued_count": len(enqueued),
        "major_count": len(majors),
        "minor_count": len(minors),
        "skipped_count": len(results) - len(enqueued),
        "queue_path": str(queue_path or miss_research_queue_path()),
        "silent_product_merge": False,
        "network_upload": False,
        "results": results,
        "pending_queue": pending_research_queue(queue_path),
    }


def triage_pending_telemetry(
    *,
    telemetry_path: Path | None = None,
    queue_path: Path | None = None,
    notes_dir: Path | None = None,
    severity: str | None = None,
    write_note: bool = True,
) -> dict[str, Any]:
    """
    Triage research-eligible pending miss/FP/FN from local JSONL.

    Does not mark ``processed_by_research`` — feedback_loop / export callers
    own that flag after the full feedback cycle.
    """
    rows = pending_miss_telemetry(
        telemetry_path,
        severity=severity,
        research_eligible_only=True,
    )
    rows = [r for r in rows if str(r.get("label") or "") in MISS_LABELS]
    summary = triage_rows(
        rows,
        queue_path=queue_path,
        notes_dir=notes_dir,
        write_note=write_note,
    )
    summary["source_path"] = str(telemetry_path or miss_telemetry_path())
    summary["source"] = "pending_miss_telemetry"
    return summary


def triage_export_bundle(
    bundle: dict[str, Any],
    *,
    queue_path: Path | None = None,
    notes_dir: Path | None = None,
    write_note: bool = True,
) -> dict[str, Any]:
    """Ingest an ``--export-miss-telemetry`` JSON bundle into the research queue."""
    if not bundle.get("research_consent", True):
        return {
            "triaged_at": _utc_now(),
            "bot": "miss_telemetry_triage",
            "enqueued_count": 0,
            "skipped": True,
            "reason": "export_bundle_research_consent_false",
            "silent_product_merge": False,
            "network_upload": False,
        }
    events = [
        row
        for row in list(bundle.get("events") or [])
        if str(row.get("label") or "") in MISS_LABELS
    ]
    summary = triage_rows(
        events,
        queue_path=queue_path,
        notes_dir=notes_dir,
        write_note=write_note,
    )
    summary["source"] = "export_bundle"
    summary["export_count"] = int(bundle.get("count") or len(events))
    return summary


def _parse_inbox_payload(text: str) -> list[dict[str, Any]]:
    """
    Accept either:
      * JSONL of telemetry events (or already-queued items)
      * a single export-bundle JSON object
      * a JSON array of events
    """
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            if "events" in obj:
                return list(obj.get("events") or [])
            return [obj]
    if stripped.startswith("["):
        try:
            arr = json.loads(stripped)
        except json.JSONDecodeError:
            arr = None
        if isinstance(arr, list):
            return [row for row in arr if isinstance(row, dict)]

    rows: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def triage_inbox(
    inbox_path: Path,
    *,
    queue_path: Path | None = None,
    notes_dir: Path | None = None,
    write_note: bool = True,
) -> dict[str, Any]:
    """
    Cloud/Project intake: copy of export or JSONL at
    ``internal/miss-telemetry/inbox.jsonl`` (or any path).
    """
    if not inbox_path.is_file():
        return {
            "triaged_at": _utc_now(),
            "bot": "miss_telemetry_triage",
            "enqueued_count": 0,
            "skipped": True,
            "reason": "inbox_missing",
            "source_path": str(inbox_path),
            "silent_product_merge": False,
            "network_upload": False,
        }
    try:
        text = inbox_path.read_text(encoding="utf-8")
    except OSError as exc:
        return {
            "triaged_at": _utc_now(),
            "bot": "miss_telemetry_triage",
            "enqueued_count": 0,
            "skipped": True,
            "reason": f"inbox_unreadable:{exc}",
            "source_path": str(inbox_path),
            "silent_product_merge": False,
            "network_upload": False,
        }

    # Whole-file export bundle (pretty JSON) vs JSONL.
    rows = _parse_inbox_payload(text)
    # If the file looked like a consent-denied export, honor that.
    try:
        maybe = json.loads(text.strip())
        if isinstance(maybe, dict) and maybe.get("research_consent") is False:
            return triage_export_bundle(
                maybe,
                queue_path=queue_path,
                notes_dir=notes_dir,
                write_note=write_note,
            )
    except json.JSONDecodeError:
        pass

    miss_rows = [r for r in rows if str(r.get("label") or "") in MISS_LABELS]
    summary = triage_rows(
        miss_rows,
        queue_path=queue_path,
        notes_dir=notes_dir,
        write_note=write_note,
    )
    summary["source"] = "inbox"
    summary["source_path"] = str(inbox_path)
    return summary


def mark_queue_status(
    event_id: str,
    status: QueueStatus,
    *,
    queue_path: Path | None = None,
) -> bool:
    """Rewrite queue JSONL updating ``status`` for a matching event_id."""
    target = queue_path or miss_research_queue_path()
    rows = iter_research_queue(target)
    found = False
    rewritten: list[str] = []
    for row in rows:
        if row.get("event_id") == event_id:
            row = dict(row)
            row["status"] = status
            row["status_updated_at"] = _utc_now()
            found = True
        rewritten.append(json.dumps(row, ensure_ascii=False))
    if found:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "\n".join(rewritten) + ("\n" if rewritten else ""),
            encoding="utf-8",
        )
    return found
