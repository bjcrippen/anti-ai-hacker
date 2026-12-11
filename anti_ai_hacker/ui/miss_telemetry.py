"""
LiveThreatMonitor miss / FP / FN / error / version-mismatch telemetry.

Capture is **user- or operator-initiated** (Status/tray report, or local API)
for miss/FP/FN. Errors and version mismatches may also be recorded by the
app locally (updater failures, pin drift) — still never phone-home.

Install-time consent (``miss_consent``) gates research/bot handoff — **not**
product use. Deny = local JSONL only (install/tray/monitor still work).
Approve = rows are research-eligible with no per-event prompts.
No silent off-box send from the app itself; export/intake is file-based.

Handoff (documented for Project research / feedback-loop workflow)
-----------------------------------------------------------------
Primary path (app data):
  Windows: %LOCALAPPDATA%\\AntiAIHacker\\logs\\miss_telemetry.jsonl
  Linux/macOS: ~/.anti_ai_hacker/logs/miss_telemetry.jsonl

Each line includes ``research_eligible`` (from install consent at capture),
``severity`` (major|minor), and ``build_track``. Research / feedback intake
should use ``pending_miss_telemetry()`` / ``--export-miss-telemetry``
(approved + unprocessed only):

* **major** → immediate out-of-cycle build PR → auto-merge after viability
* **minor** → daily 2 PM Pacific build → auto-merge after viability
* **version_mismatch** → ``tools/check_version_sync.py`` fix path
* **error** → classify → code-fix proposal (viability required)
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
from anti_ai_hacker.ui.miss_consent import is_miss_research_consented

SCHEMA_VERSION = 1

MissLabel = Literal[
    "miss",
    "false_positive",
    "false_negative",
    "error",
    "version_mismatch",
]
MissSeverity = Literal["major", "minor"]
BuildTrack = Literal["immediate_out_of_cycle", "daily_5pm"]

VALID_LABELS: frozenset[str] = frozenset(
    {
        "miss",
        "false_positive",
        "false_negative",
        "error",
        "version_mismatch",
    }
)
VALID_SEVERITIES: frozenset[str] = frozenset({"major", "minor"})
FEEDBACK_LABELS: frozenset[str] = frozenset({"error", "version_mismatch"})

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
    research_eligible: bool = False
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

    Minor (normal daily → 2 PM Pacific build):
      - shadow_ai_inventory noise, inventory-only API hosts, gated noisy ports,
        free-form misses without major markers, or user override to minor
    """
    if user_severity in VALID_SEVERITIES:
        return user_severity, ["user_override"]  # type: ignore[return-value]

    # Feedback-loop labels: version drift is always fast-track; errors escalate
    # on crash/critical language, otherwise daily track.
    if label == "version_mismatch":
        return "major", ["version_pin_drift"]
    if label == "error":
        blob_err = " ".join(
            part for part in (detail, source, notes, event_kind, category) if part
        ).lower()
        if any(
            marker in blob_err
            for marker in (
                "traceback",
                "crash",
                "fatal",
                "segfault",
                "unhandled",
                "critical",
            )
        ):
            return "major", ["error_critical_or_crash"]
        return "minor", ["error_default_minor"]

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


def format_build_track_for_ui(build_track: str) -> str:
    """User-facing schedule label (wire token ``daily_5pm`` → 2 PM Pacific)."""
    token = (build_track or "").strip()
    if token in {"daily_5pm", "daily_2pm"}:
        return "daily 2 PM Pacific"
    if token == "immediate_out_of_cycle":
        return "out-of-cycle"
    return token or "unknown track"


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
    research_eligible: bool | None = None,
) -> MissTelemetryEvent:
    """
    Classify and always persist one local JSONL row.

    ``research_eligible`` defaults from install-time consent. Denied/undecided
    consent still logs locally — it only blocks research export/pipeline.
    No per-miss consent prompt.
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
    eligible = (
        bool(research_eligible)
        if research_eligible is not None
        else is_miss_research_consented()
    )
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
        research_eligible=eligible,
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
    research_eligible_only: bool = True,
) -> list[dict[str, Any]]:
    """
    Rows for research intake.

    Default: unprocessed **and** ``research_eligible`` (install consent approved
    at capture). Denied consent rows stay local-only and are excluded.
    """
    out: list[dict[str, Any]] = []
    for row in iter_miss_telemetry(path):
        if row.get("processed_by_research"):
            continue
        if research_eligible_only and not row.get("research_eligible"):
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
    """Bundle research-eligible pending rows (empty when install consent denied)."""
    pending = pending_miss_telemetry(path, severity=severity, research_eligible_only=True)
    by_label: dict[str, int] = {}
    for row in pending:
        label = str(row.get("label") or "unknown")
        by_label[label] = by_label.get(label, 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "exported_at": _utc_now_iso(),
        "source_path": str(path or miss_telemetry_path()),
        "research_consent": is_miss_research_consented(),
        "count": len(pending),
        "by_label": by_label,
        "events": pending,
        "network_upload": False,
        "note": (
            "App never phones home. Copy this export into Project "
            "internal/miss-telemetry/inbox.jsonl for cloud intake, then "
            "python -m anti_ai_hacker.bots --triage-miss-telemetry "
            "--miss-inbox PATH; or run --process-feedback / "
            "--triage-miss-telemetry locally."
        ),
    }


def record_error_telemetry(
    *,
    detail: str,
    source: str = "",
    notes: str = "",
    event_kind: str = "app_error",
    category: str = "error",
    user_severity: str | None = None,
    path: Path | None = None,
    app_version: str | None = None,
    extras: dict[str, Any] | None = None,
    research_eligible: bool | None = None,
) -> MissTelemetryEvent:
    """
    Persist a local error row for the feedback loop.

    Same consent gate as miss telemetry: deny → local only; approve →
    research-eligible for bot ingest. Never uploads by itself.
    """
    return record_miss_telemetry(
        label="error",
        detail=detail,
        source=source,
        notes=notes,
        event_kind=event_kind,
        category=category or "error",
        user_severity=user_severity,
        path=path,
        app_version=app_version,
        extras=extras,
        research_eligible=research_eligible,
    )


def record_version_mismatch(
    *,
    detail: str,
    expected: str = "",
    actual: str = "",
    source: str = "version_sync",
    notes: str = "",
    path: Path | None = None,
    app_version: str | None = None,
    extras: dict[str, Any] | None = None,
    research_eligible: bool | None = None,
) -> MissTelemetryEvent:
    """
    Persist a local version-mismatch row (always major / out-of-cycle).

    Consent still gates export/bot intake. App does not network-upload.
    """
    payload = dict(extras or {})
    if expected:
        payload.setdefault("expected_version", expected)
    if actual:
        payload.setdefault("actual_version", actual)
    return record_miss_telemetry(
        label="version_mismatch",
        detail=detail,
        source=source,
        notes=notes,
        event_kind="version_mismatch",
        category="version",
        path=path,
        app_version=app_version,
        extras=payload,
        research_eligible=research_eligible,
    )


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
