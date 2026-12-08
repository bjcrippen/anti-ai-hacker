"""
LiveThreatMonitor miss / false-positive / false-negative telemetry.

Capture is **user- or operator-initiated** (Status/tray report, or local API).
This is not passive production telemetry: FP/FN cannot be known without ground
truth, and LiveThreatMonitor still only emits positive hits on its own.

Local-only JSONL handoff for the daytime threat-research bot path.
No network upload — research bots (or operators) read the file from disk.
End-to-end “capture → send → bot processes” is **not** automatic: cloud agents
cannot read end-user LOCALAPPDATA; copy/export into the Project store inbox
(or an operator-shared path) is required. In-app research_bot does not yet
consume these rows.

Handoff (documented for Project research workflow)
-------------------------------------------------
Primary path (app data):
  Windows: %LOCALAPPDATA%\\AntiAIHacker\\logs\\miss_telemetry.jsonl
  Linux/macOS: ~/.anti_ai_hacker/logs\\miss_telemetry.jsonl

Each line is one structured event with ``severity`` (major|minor) and
``build_track`` (immediate_out_of_cycle | daily_5pm). Research bots should
prefer rows where ``processed_by_research`` is false:

* **major** → investigate + code immediately → viability → out-of-cycle build PR
  → **auto-merge to main** when viability passes (policy: auto-merge ON)
* **minor** → normal daily research → viability → 5 PM Pacific build
  → **auto-merge to main** when viability passes

Optional Project-store sync for cloud agents that cannot read LOCALAPPDATA:
  copy/export pending rows into the Project store inbox documented in
  docs/live-monitor-miss-telemetry.md (store path under Context).
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from anti_ai_hacker.bots.paths import miss_telemetry_path
from anti_ai_hacker.ui.build_version import display_version

SCHEMA_VERSION = 1

MissLabel = Literal["miss", "false_positive", "false_negative"]
MissSeverity = Literal["major", "minor"]
BuildTrack = Literal["immediate_out_of_cycle", "daily_5pm"]

VALID_LABELS: frozenset[str] = frozenset(
    {"miss", "false_positive", "false_negative"}
)
VALID_SEVERITIES: frozenset[str] = frozenset({"major", "minor"})

# Detail/source/notes substrings that elevate a report to major.
_MAJOR_TEXT_MARKERS: tuple[str, ...] = (
    "malicious_agent",
    "ai-malware",
    "file ioc",
    "artex",
    "artx",
    "webshell",
    "promptsteal",
    "promptflux",
    "non-loopback",
    "0.0.0.0",
    "[::]",
    "listening on ai-tooling port",  # elevated when paired with exposure language
)

_CRITICAL_NOTE_MARKERS: tuple[str, ...] = (
    "critical",
    "severe",
    "ransomware",
    "exfil",
    "exfiltration",
    "c2",
    "compromise",
    "breach",
    "credential theft",
    "widespread",
)

_CREDENTIAL_PATH_MARKERS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".azure",
    "gnupg",
    "credentials",
    "gcloud",
)

_EXPOSURE_RE = re.compile(
    r"(non[- ]loopback|0\.0\.0\.0|\[::\]|bind(?:ing)?\s+(?:to\s+)?(?:all|public))",
    re.I,
)


@dataclass(frozen=True)
class MissTelemetryEvent:
    """Structured miss / FP / FN record persisted as one JSONL line."""

    schema_version: int
    ts: str
    label: str
    severity: str
    build_track: str
    severity_reasons: tuple[str, ...]
    event_id: str
    event_kind: str
    event_ts: float | None
    category: str
    detail: str
    source: str
    notes: str
    app_version: str
    processed_by_research: bool = False
    user_severity_override: str | None = None
    extras: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        # Keep JSON compact / stable: drop empty extras.
        if not payload.get("extras"):
            payload.pop("extras", None)
        if payload.get("user_severity_override") is None:
            payload.pop("user_severity_override", None)
        return payload


def new_event_id() -> str:
    return uuid.uuid4().hex[:16]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def category_from_kind(kind: str) -> str:
    if kind.startswith("live_") and kind != "live_hit" and kind != "live_info":
        return kind[len("live_") :]
    return ""


def classify_miss_severity(
    *,
    label: str,
    detail: str = "",
    source: str = "",
    notes: str = "",
    event_kind: str = "",
    category: str = "",
    user_severity: str | None = None,
    signatures: Any | None = None,
) -> tuple[MissSeverity, list[str]]:
    """
    Classify a miss/FP/FN report as major or minor.

    Major (fast-track immediate out-of-cycle build PR after viability):
      - high-severity signal (malicious_agent process/host, high file IOC,
        AI-malware / ARTEX / webshell language)
      - widespread impact (non-loopback / 0.0.0.0 / public bind exposure)
      - core detection gap (miss/FN on credential-path activity, or user notes
        describing critical/compromise/exfil impact)
      - false positive on a high-severity rule (risk of users disabling monitor)
      - explicit user override to major

    Minor (normal daily → 5 PM Pacific build):
      - shadow_ai_inventory noise, inventory-only API hosts, gated noisy ports,
        free-form misses without major markers, or user override to minor
    """
    if user_severity in VALID_SEVERITIES:
        return user_severity, ["user_override"]  # type: ignore[return-value]

    reasons: list[str] = []
    blob = " ".join(
        part for part in (detail, source, notes, event_kind, category) if part
    ).lower()

    if "malicious_agent" in blob:
        reasons.append("malicious_agent_signal")
    if any(marker in blob for marker in ("ai-malware", "file ioc", "ioc appeared")):
        reasons.append("high_file_ioc_language")
    if any(marker in blob for marker in ("artex", "artx", "webshell", "promptsteal", "promptflux")):
        reasons.append("offensive_framework_or_malware_family")
    if _EXPOSURE_RE.search(blob):
        reasons.append("widespread_network_exposure")
    if any(marker in blob for marker in _CREDENTIAL_PATH_MARKERS):
        if label in {"miss", "false_negative"}:
            reasons.append("core_credential_path_gap")
        elif "sensitive watch" in blob or category == "file":
            # FP on credential-path watch can still be major product noise.
            reasons.append("credential_path_signal")

    if label in {"miss", "false_negative"} and any(
        marker in blob for marker in _CRITICAL_NOTE_MARKERS
    ):
        reasons.append("user_described_critical_impact")

    # Signature-pack severity (process / host / high file name IOC).
    try:
        sigs = signatures
        if sigs is None:
            from anti_ai_hacker.ui.live_signatures import default_live_signatures

            sigs = default_live_signatures()
        src = (source or "").lower()
        if src:
            if getattr(sigs, "process_severity", None) and sigs.process_severity(src) == "malicious_agent":
                reasons.append("process_malicious_agent")
            if getattr(sigs, "host_severity", None) and sigs.host_severity(src) == "malicious_agent":
                reasons.append("host_malicious_agent")
            high_files = {n.lower() for n in getattr(sigs, "file_name_markers", ())}
            if src in high_files or Path(src).name.lower() in high_files:
                reasons.append("signature_high_file_ioc")
            prefixes = tuple(
                p.lower() for p in getattr(sigs, "file_prefix_markers", ())
            )
            name = Path(src.replace("\\", "/")).name.lower()
            if prefixes and any(name.startswith(p) for p in prefixes):
                reasons.append("signature_file_prefix_ioc")
    except Exception:  # noqa: BLE001 — classification must never break reporting
        pass

    # FP on elevated signals → major (trust / disable risk).
    if label == "false_positive":
        elevated = {
            "malicious_agent_signal",
            "high_file_ioc_language",
            "offensive_framework_or_malware_family",
            "process_malicious_agent",
            "host_malicious_agent",
            "signature_high_file_ioc",
            "signature_file_prefix_ioc",
            "widespread_network_exposure",
        }
        if elevated.intersection(reasons):
            reasons.append("false_positive_on_high_severity_rule")

    # Deduplicate while preserving order.
    deduped: list[str] = []
    seen: set[str] = set()
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            deduped.append(reason)

    if deduped:
        return "major", deduped
    return "minor", ["default_minor"]


def build_track_for_severity(severity: str) -> BuildTrack:
    if severity == "major":
        return "immediate_out_of_cycle"
    return "daily_5pm"


def record_miss_telemetry(
    *,
    label: str,
    detail: str = "",
    source: str = "",
    notes: str = "",
    event_id: str = "",
    event_kind: str = "",
    event_ts: float | None = None,
    category: str = "",
    user_severity: str | None = None,
    path: Path | None = None,
    app_version: str | None = None,
    extras: dict[str, Any] | None = None,
) -> MissTelemetryEvent:
    """
    Classify, persist one JSONL row, and return the structured event.

    Research-bot handoff: append-only ``miss_telemetry.jsonl`` under app data
    (see module docstring). Daytime research reads pending rows; major rows
    fast-track an out-of-cycle build PR after viability.
    """
    if label not in VALID_LABELS:
        raise ValueError(f"invalid miss telemetry label: {label!r}")
    if user_severity is not None and user_severity not in VALID_SEVERITIES:
        raise ValueError(f"invalid severity override: {user_severity!r}")

    cat = category or category_from_kind(event_kind)
    severity, reasons = classify_miss_severity(
        label=label,
        detail=detail,
        source=source,
        notes=notes,
        event_kind=event_kind,
        category=cat,
        user_severity=user_severity,
    )
    track = build_track_for_severity(severity)
    event = MissTelemetryEvent(
        schema_version=SCHEMA_VERSION,
        ts=_utc_now_iso(),
        label=label,
        severity=severity,
        build_track=track,
        severity_reasons=tuple(reasons),
        event_id=event_id or new_event_id(),
        event_kind=event_kind,
        event_ts=event_ts,
        category=cat,
        detail=detail,
        source=source,
        notes=notes.strip(),
        app_version=app_version or display_version(demo_mode=False),
        processed_by_research=False,
        user_severity_override=user_severity,
        extras=dict(extras or {}),
    )
    target = path or miss_telemetry_path()
    _append_jsonl(target, event.to_dict())
    return event


def iter_miss_telemetry(path: Path | None = None) -> list[dict[str, Any]]:
    target = path or miss_telemetry_path()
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


def pending_miss_telemetry(
    path: Path | None = None,
    *,
    severity: str | None = None,
) -> list[dict[str, Any]]:
    """Rows not yet consumed by the research bot; optional severity filter."""
    out: list[dict[str, Any]] = []
    for row in iter_miss_telemetry(path):
        if row.get("processed_by_research"):
            continue
        if severity and row.get("severity") != severity:
            continue
        out.append(row)
    return out


def mark_miss_processed(
    event_id: str,
    path: Path | None = None,
) -> bool:
    """Rewrite JSONL marking ``processed_by_research`` for a matching event_id."""
    target = path or miss_telemetry_path()
    rows = iter_miss_telemetry(target)
    found = False
    rewritten: list[str] = []
    for row in rows:
        if row.get("event_id") == event_id:
            row = dict(row)
            row["processed_by_research"] = True
            found = True
        rewritten.append(json.dumps(row, ensure_ascii=False))
    if found:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "\n".join(rewritten) + ("\n" if rewritten else ""),
            encoding="utf-8",
        )
    return found


def export_pending_json(
    path: Path | None = None,
    *,
    severity: str | None = None,
) -> dict[str, Any]:
    """Bundle pending rows for Project-store sync / research bot intake."""
    pending = pending_miss_telemetry(path, severity=severity)
    return {
        "schema_version": SCHEMA_VERSION,
        "exported_at": _utc_now_iso(),
        "source_path": str(path or miss_telemetry_path()),
        "count": len(pending),
        "events": pending,
    }


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
