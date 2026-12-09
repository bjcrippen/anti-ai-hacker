"""
Permission-gated threat containment (quarantine / delete).

Never remediates silently. Callers must pass explicit user confirmation flags;
quarantine and delete each require their own consent. Quarantine moves files
into an isolated recoverable tree and writes a JSON manifest (original path,
SHA-256, threat id, timestamp). Delete requires a separate, harder confirmation
distinct from quarantine consent.

Default quarantine root (Windows demo/personal):
  ``%LOCALAPPDATA%\\AntiAIHacker\\quarantine``
Override: env ``ANTI_AI_HACKER_QUARANTINE``.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from anti_ai_hacker.bots.paths import quarantine_dir

if TYPE_CHECKING:
    from anti_ai_hacker.ui.threat_intel_xref import ThreatIntelXrefResult

SCHEMA_VERSION = 1
MANIFEST_FILENAME = "manifest.json"
QUARANTINE_ENV = "ANTI_AI_HACKER_QUARANTINE"

ActionKind = Literal["quarantine", "delete", "restore", "ignore"]


class ContainmentError(Exception):
    """Base for containment failures."""


class PermissionRequired(ContainmentError):
    """Raised when an action is attempted without explicit user permission."""


class ContainmentStateError(ContainmentError):
    """Invalid state (missing file, bad manifest, already acted)."""


class Action(str, Enum):
    QUARANTINE = "quarantine"
    DELETE = "delete"
    RESTORE = "restore"
    IGNORE = "ignore"


@dataclass(frozen=True)
class ContainmentCandidate:
    """An installed-payload finding offered for quarantine or delete."""

    candidate_id: str
    threat_id: str
    path: str
    description: str
    finding_category: str  # process | file
    finding_detail: str
    source: str = ""
    severity: str = "malicious_agent"
    detected_at: str = ""
    offer_status: str = "pending"  # pending | offered | acted | dismissed
    # Populated by threat_intel_xref before the containment offer UI.
    intel_xref: "ThreatIntelXrefResult | None" = None

    def describe_for_user(self) -> str:
        """Clear human-readable offer text (what was found + option effects)."""
        intel_block = ""
        if self.intel_xref is not None:
            intel_block = "\n\n" + self.intel_xref.format_for_ui()
        return (
            f"Installed threat candidate detected.\n\n"
            f"Threat id: {self.threat_id}\n"
            f"Path: {self.path}\n"
            f"Severity: {self.severity}\n"
            f"Signal: {self.finding_category} / {self.source or '(none)'}\n\n"
            f"{self.description}\n\n"
            f"Detail: {self.finding_detail}"
            f"{intel_block}\n\n"
            "Options:\n"
            "• Quarantine — move the file to an isolated recoverable folder "
            "under AntiAIHacker\\quarantine and record a manifest "
            "(original path, hash, threat id, timestamp). The original is "
            "removed from its install location but can be restored later.\n"
            "• Delete — permanently remove the file. This is irreversible "
            "from Anti AI Hacker and requires a separate, stronger confirmation "
            "than quarantine.\n"
            "• Ignore — leave the file in place; no remediation."
        )


@dataclass
class QuarantineManifest:
    """Recoverability record written next to quarantined bytes."""

    schema_version: int
    entry_id: str
    original_path: str
    quarantined_path: str
    sha256: str
    size_bytes: int
    threat_id: str
    candidate_id: str
    finding_category: str
    finding_detail: str
    source: str
    quarantined_at: str
    restored_at: str | None = None
    deleted_at: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> QuarantineManifest:
        return cls(
            schema_version=int(raw.get("schema_version") or SCHEMA_VERSION),
            entry_id=str(raw["entry_id"]),
            original_path=str(raw["original_path"]),
            quarantined_path=str(raw["quarantined_path"]),
            sha256=str(raw["sha256"]),
            size_bytes=int(raw.get("size_bytes") or 0),
            threat_id=str(raw.get("threat_id") or ""),
            candidate_id=str(raw.get("candidate_id") or ""),
            finding_category=str(raw.get("finding_category") or ""),
            finding_detail=str(raw.get("finding_detail") or ""),
            source=str(raw.get("source") or ""),
            quarantined_at=str(raw.get("quarantined_at") or ""),
            restored_at=(str(raw["restored_at"]) if raw.get("restored_at") else None),
            deleted_at=(str(raw["deleted_at"]) if raw.get("deleted_at") else None),
            extra=dict(raw.get("extra") or {}),
        )


@dataclass(frozen=True)
class ContainmentResult:
    ok: bool
    action: Action
    message: str
    path: str = ""
    entry_id: str | None = None
    manifest: QuarantineManifest | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def quarantine_root() -> Path:
    """Isolated quarantine tree (recoverable). Delegates to ``quarantine_dir``."""
    # Env override honored inside bots.paths.quarantine_dir.
    _ = os.environ.get(QUARANTINE_ENV, "")  # documented public name
    return quarantine_dir()


def new_candidate_id() -> str:
    return uuid.uuid4().hex[:16]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _require_quarantine_permission(*, user_confirmed: bool) -> None:
    if not user_confirmed:
        raise PermissionRequired(
            "Quarantine refused: explicit user confirmation is required "
            "(no silent remediation)."
        )


def _require_delete_permission(
    *,
    user_confirmed: bool,
    delete_confirmed: bool,
) -> None:
    """Delete needs both the action choice and a harder second confirmation."""
    if not user_confirmed:
        raise PermissionRequired(
            "Delete refused: explicit user confirmation is required "
            "(no silent remediation)."
        )
    if not delete_confirmed:
        raise PermissionRequired(
            "Delete refused: a separate delete confirmation is required "
            "(distinct from quarantine consent)."
        )


def quarantine_path(
    path: str | Path,
    *,
    threat_id: str,
    user_confirmed: bool = False,
    candidate_id: str = "",
    finding_category: str = "file",
    finding_detail: str = "",
    source: str = "",
    entry_id: str | None = None,
) -> ContainmentResult:
    """
    Move ``path`` into quarantine and write a recoverability manifest.

    Requires ``user_confirmed=True``. Does not delete permanently.
    """
    _require_quarantine_permission(user_confirmed=user_confirmed)
    src = Path(path)
    if not src.is_file():
        raise ContainmentStateError(f"quarantine target is not a file: {src}")

    eid = entry_id or uuid.uuid4().hex
    digest = sha256_file(src)
    size = src.stat().st_size
    slot = quarantine_root() / eid
    slot.mkdir(parents=True, exist_ok=False)
    dest = slot / src.name
    # Move (not copy) so the install location is cleared but bytes are kept.
    shutil.move(str(src), str(dest))
    manifest = QuarantineManifest(
        schema_version=SCHEMA_VERSION,
        entry_id=eid,
        original_path=str(src),
        quarantined_path=str(dest),
        sha256=digest,
        size_bytes=size,
        threat_id=threat_id,
        candidate_id=candidate_id or "",
        finding_category=finding_category,
        finding_detail=finding_detail,
        source=source,
        quarantined_at=_utc_now(),
    )
    (slot / MANIFEST_FILENAME).write_text(
        json.dumps(manifest.to_dict(), indent=2) + "\n",
        encoding="utf-8",
    )
    return ContainmentResult(
        ok=True,
        action=Action.QUARANTINE,
        message=f"Quarantined to {dest} (manifest recorded; recoverable).",
        path=str(dest),
        entry_id=eid,
        manifest=manifest,
    )


def delete_path(
    path: str | Path,
    *,
    threat_id: str,
    user_confirmed: bool = False,
    delete_confirmed: bool = False,
    candidate_id: str = "",
    finding_detail: str = "",
) -> ContainmentResult:
    """
    Permanently delete ``path``.

    Requires ``user_confirmed=True`` **and** ``delete_confirmed=True``
    (separate, harder confirmation than quarantine).
    """
    _require_delete_permission(
        user_confirmed=user_confirmed,
        delete_confirmed=delete_confirmed,
    )
    target = Path(path)
    if not target.is_file():
        raise ContainmentStateError(f"delete target is not a file: {target}")
    # Best-effort hash for the status trail before irreversible unlink.
    try:
        digest = sha256_file(target)
    except OSError:
        digest = ""
    target.unlink()
    return ContainmentResult(
        ok=True,
        action=Action.DELETE,
        message=(
            f"Permanently deleted {target} "
            f"(threat_id={threat_id}, sha256={digest or 'n/a'}, "
            f"candidate={candidate_id or 'n/a'}). "
            f"Context: {finding_detail[:200]}"
        ),
        path=str(target),
        entry_id=None,
        manifest=None,
    )


def load_manifest(entry_id: str) -> QuarantineManifest:
    slot = quarantine_root() / entry_id
    manifest_path = slot / MANIFEST_FILENAME
    if not manifest_path.is_file():
        raise ContainmentStateError(f"no quarantine manifest for entry {entry_id}")
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    return QuarantineManifest.from_dict(raw)


def restore_from_quarantine(
    entry_id: str,
    *,
    user_confirmed: bool = False,
    destination: str | Path | None = None,
) -> ContainmentResult:
    """
    Move quarantined bytes back to the original path (or ``destination``).

    Minimal restore path — requires explicit confirmation.
    """
    if not user_confirmed:
        raise PermissionRequired(
            "Restore refused: explicit user confirmation is required."
        )
    manifest = load_manifest(entry_id)
    if manifest.restored_at or manifest.deleted_at:
        raise ContainmentStateError(
            f"quarantine entry {entry_id} already finalized "
            f"(restored_at={manifest.restored_at}, deleted_at={manifest.deleted_at})"
        )
    src = Path(manifest.quarantined_path)
    if not src.is_file():
        raise ContainmentStateError(f"quarantined file missing: {src}")
    dest = Path(destination) if destination is not None else Path(manifest.original_path)
    if dest.exists():
        raise ContainmentStateError(f"restore destination already exists: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src), str(dest))
    # Verify hash when possible.
    try:
        if sha256_file(dest) != manifest.sha256:
            raise ContainmentStateError(
                f"restore hash mismatch for {entry_id}: expected {manifest.sha256}"
            )
    except OSError as exc:
        raise ContainmentStateError(f"restore hash check failed: {exc}") from exc

    updated = QuarantineManifest(
        schema_version=manifest.schema_version,
        entry_id=manifest.entry_id,
        original_path=manifest.original_path,
        quarantined_path=manifest.quarantined_path,
        sha256=manifest.sha256,
        size_bytes=manifest.size_bytes,
        threat_id=manifest.threat_id,
        candidate_id=manifest.candidate_id,
        finding_category=manifest.finding_category,
        finding_detail=manifest.finding_detail,
        source=manifest.source,
        quarantined_at=manifest.quarantined_at,
        restored_at=_utc_now(),
        deleted_at=None,
        extra=dict(manifest.extra),
    )
    slot = quarantine_root() / entry_id
    (slot / MANIFEST_FILENAME).write_text(
        json.dumps(updated.to_dict(), indent=2) + "\n",
        encoding="utf-8",
    )
    return ContainmentResult(
        ok=True,
        action=Action.RESTORE,
        message=f"Restored {entry_id} → {dest}",
        path=str(dest),
        entry_id=entry_id,
        manifest=updated,
    )


def list_quarantine_entries() -> list[QuarantineManifest]:
    root = quarantine_root()
    entries: list[QuarantineManifest] = []
    try:
        children = list(root.iterdir())
    except OSError:
        return []
    for child in children:
        manifest_path = child / MANIFEST_FILENAME
        if not manifest_path.is_file():
            continue
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
            entries.append(QuarantineManifest.from_dict(raw))
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            continue
    return entries
