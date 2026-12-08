"""
Map LiveThreatMonitor findings → containment offer candidates.

Only **installed payload** hits become auto-offers (quarantine/delete).
Status-only inventory (``shadow_ai_inventory``), network-only signals, and
generic sensitive-directory noise do **not** auto-offer remediation.
"""

from __future__ import annotations

import os
import re
import threading
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Protocol

from anti_ai_hacker.ui.containment import ContainmentCandidate, new_candidate_id
from anti_ai_hacker.ui.live_signatures import LiveSignatureSet, default_live_signatures


class FindingLike(Protocol):
    """Minimal live-finding shape (avoids circular import with live_monitor)."""

    category: str
    detail: str
    source: str

# Well-known installed-threat directory / path fragments from research intel
# (gh0st / Carbonato / Hermes / PentestCode / ARTEX host installs).
_WELL_KNOWN_THREAT_DIR_MARKERS: tuple[str, ...] = (
    "/opt/gh0st",
    "/opt/artex",
    "/opt/carbonato",
    "/root/.hermes",
    "/.hermes/",
    "/.pentestcode/",
    "programdata\\artx",
    "programdata/artx",
    "programdata\\artex",
    "programdata/artex",
    "\\gh0st\\",
    "/gh0st/",
    "\\carbonato\\",
    "/carbonato/",
    "\\hermes\\loot",
    "/hermes/loot",
    "pentestcode",
)

# Path substrings that indicate a durable install location (not ephemeral temp).
_INSTALL_LOCATION_MARKERS: tuple[str, ...] = (
    "program files",
    "program files (x86)",
    "programdata",
    "\\appdata\\local\\",
    "/appdata/local/",
    "\\appdata\\roaming\\",
    "/appdata/roaming/",
    "/opt/",
    "/usr/local/",
    "/usr/sbin/",
    "/root/",
)

# Ephemeral / status-watch locations that should not auto-offer delete by path alone.
_NON_INSTALL_MARKERS: tuple[str, ...] = (
    "\\temp\\",
    "/temp/",
    "\\tmp\\",
    "/tmp/",
    "/windows/temp",
    "\\windows\\temp",
    "/.ssh/",
    "\\.ssh\\",
    "/.aws/",
    "\\.aws\\",
    "/.azure/",
    "\\.azure\\",
    "/.gnupg/",
    "\\.gnupg\\",
    "microsoft\\credentials",
    "microsoft/credentials",
)

# Windows: allow spaces (Program Files) but stop before CLI flags / quotes.
_WIN_PATH = re.compile(
    r"(?P<path>[A-Za-z]:[\\/][^\"\'\r\n]+?"
    r"(?:\.exe|\.dll|\.bat|\.cmd|\.ps1|\.msi|\.bin|\.sh|\.py|\.jar|\.txt|\.jsp|\.aspx|\.php|\.zip))",
    re.IGNORECASE,
)
_WIN_PATH_LOOSE = re.compile(
    r"(?P<path>[A-Za-z]:[\\/][^\"\'\r\n]+?)(?=\s+--|\s*$)",
    re.IGNORECASE,
)
_POSIX_PATH = re.compile(
    r"(?P<path>/(?:opt|root|usr|home|tmp|var)[^\s\"']+)",
    re.IGNORECASE,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _normalize_path_text(path: str) -> str:
    return path.replace("\\", "/").lower()


def is_ephemeral_or_credential_watch(path: str) -> bool:
    lowered = _normalize_path_text(path)
    # Windows %TEMP% / %TMP% (typically AppData\Local\Temp).
    temp = (os.environ.get("TEMP") or os.environ.get("TMP") or "").replace("\\", "/").lower()
    if temp and lowered.startswith(temp.rstrip("/") + "/"):
        return True
    # Explicit temp / credential watches — not durable installs.
    if "/appdata/local/temp/" in lowered or "/appdata/roaming/temp/" in lowered:
        return True
    if "/windows/temp/" in lowered:
        return True
    return any(marker in lowered for marker in _NON_INSTALL_MARKERS)


def is_well_known_threat_install_path(path: str) -> bool:
    lowered = _normalize_path_text(path)
    return any(marker in lowered for marker in _WELL_KNOWN_THREAT_DIR_MARKERS)


def _has_strong_install_marker(lowered: str) -> bool:
    if any(marker in lowered for marker in _INSTALL_LOCATION_MARKERS):
        return True
    # POSIX home app dirs that research treats as installs (not TMP).
    return (
        "/.pentestcode" in lowered
        or "/.hermes" in lowered
        or "/.openclaw" in lowered
    )


def is_install_location(path: str) -> bool:
    """True when path looks like a durable installed program location."""
    if not path or not path.strip():
        return False
    if is_well_known_threat_install_path(path):
        return True
    lowered = _normalize_path_text(path)
    # AppData\\Local\\Temp is never an install, even though it contains AppData.
    if "/appdata/local/temp/" in lowered or "/appdata/roaming/temp/" in lowered:
        return False
    if "/windows/temp/" in lowered:
        return False
    # Strong install markers win even when the sandbox root is under /tmp (tests/CI).
    if _has_strong_install_marker(lowered):
        return True
    if is_ephemeral_or_credential_watch(path):
        return False
    return False


def _detail_implies_inventory_only(detail: str) -> bool:
    text = detail.lower()
    if "malicious_agent" in text:
        return False
    return "shadow_ai_inventory" in text


def _detail_implies_high_file_ioc(detail: str) -> bool:
    text = detail.lower()
    return any(
        needle in text
        for needle in (
            "ai-malware file ioc",
            "malicious_agent",
            "file ioc under programdata",
            "medium file ioc",
        )
    )


def _looks_like_abs_path(text: str) -> bool:
    if not text:
        return False
    if text.startswith("/"):
        return True
    return len(text) > 2 and text[1] == ":" and text[0].isalpha()


def _extract_embedded_path(detail: str) -> str | None:
    for rx in (_WIN_PATH, _WIN_PATH_LOOSE, _POSIX_PATH):
        matches = list(rx.finditer(detail))
        if matches:
            return matches[-1].group("path").rstrip(".,;:)")
    return None


def extract_path_from_finding(finding: FindingLike) -> str | None:
    """Best-effort path extraction from file/process findings."""
    detail = finding.detail
    if finding.category == "file":
        # Live monitor details usually end with ": {path}" — prefer that tail so
        # Windows paths with spaces (Program Files) are preserved.
        if ": " in detail:
            tail = detail.rsplit(": ", 1)[-1].strip().rstrip(".,;:)")
            if _looks_like_abs_path(tail):
                return tail
        embedded = _extract_embedded_path(detail)
        if embedded:
            return embedded
        if finding.source and _looks_like_abs_path(finding.source):
            return finding.source
        return None

    if finding.category == "process":
        return _extract_embedded_path(detail)

    return None


def finding_is_containment_eligible(
    finding: FindingLike,
    *,
    signatures: LiveSignatureSet | None = None,
) -> bool:
    """
    Installed malware / malicious_agent payload → eligible.
    Inventory-only / network / credential-watch noise → not eligible.
    """
    del signatures  # reserved for future pack-aware filters
    if finding.category == "network":
        return False
    detail = finding.detail.lower()
    if _detail_implies_inventory_only(finding.detail):
        return False
    if finding.category == "file":
        if "new path under sensitive watch" in detail:
            return False
        if "mtime change under sensitive watch" in detail and "ai-malware" not in detail:
            return False
        path = extract_path_from_finding(finding)
        if not path:
            return False
        if is_well_known_threat_install_path(path):
            return True
        if not is_install_location(path):
            return False
        return _detail_implies_high_file_ioc(finding.detail) or is_well_known_threat_install_path(
            path
        )
    if finding.category == "process":
        # Only malicious_agent process hits with a resolvable install path.
        if _detail_implies_inventory_only(finding.detail):
            return False
        if "malicious_agent" not in detail:
            return False
        path = extract_path_from_finding(finding)
        if not path:
            return False
        return is_install_location(path) or is_well_known_threat_install_path(path)
    return False


def _threat_id_for(finding: FindingLike, path: str) -> str:
    source = (finding.source or "").strip().lower()
    if source:
        return f"live:{finding.category}:{source}"
    base = Path(path.replace("\\", "/")).name.lower() or "unknown"
    return f"live:{finding.category}:{base}"


def _user_description(finding: FindingLike, path: str) -> str:
    if is_well_known_threat_install_path(path):
        family = "known-install family path (gh0st / Hermes / Carbonato / PentestCode / ARTEX-class)"
    else:
        family = "installed-location host signal"
    return (
        f"Live Threat Monitor classified this as an installable threat candidate "
        f"({family}). Anti AI Hacker will not quarantine or delete it unless you "
        f"explicitly confirm."
    )


def finding_to_candidate(
    finding: FindingLike,
    *,
    signatures: LiveSignatureSet | None = None,
) -> ContainmentCandidate | None:
    if not finding_is_containment_eligible(finding, signatures=signatures):
        return None
    path = extract_path_from_finding(finding)
    if not path:
        return None
    severity = "malicious_agent"
    if "shadow_ai_inventory" in finding.detail.lower():
        severity = "shadow_ai_inventory"
    return ContainmentCandidate(
        candidate_id=new_candidate_id(),
        threat_id=_threat_id_for(finding, path),
        path=path,
        description=_user_description(finding, path),
        finding_category=finding.category,
        finding_detail=finding.detail,
        source=finding.source,
        severity=severity,
        detected_at=_utc_now(),
        offer_status="pending",
    )


def findings_to_candidates(
    findings: Iterable[FindingLike],
    *,
    signatures: LiveSignatureSet | None = None,
) -> list[ContainmentCandidate]:
    sigs = signatures or default_live_signatures()
    out: list[ContainmentCandidate] = []
    seen_paths: set[str] = set()
    for finding in findings:
        candidate = finding_to_candidate(finding, signatures=sigs)
        if candidate is None:
            continue
        key = _normalize_path_text(candidate.path)
        if key in seen_paths:
            continue
        seen_paths.add(key)
        out.append(candidate)
    return out


class ContainmentOfferQueue:
    """Thread-safe pending offers produced by the live monitor."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: list[ContainmentCandidate] = []
        self._seen_paths: set[str] = set()

    def enqueue(self, candidate: ContainmentCandidate) -> bool:
        """Return True when newly queued (deduped by path)."""
        key = _normalize_path_text(candidate.path)
        with self._lock:
            if key in self._seen_paths:
                return False
            self._seen_paths.add(key)
            self._pending.append(candidate)
            return True

    def enqueue_many(self, candidates: Iterable[ContainmentCandidate]) -> int:
        added = 0
        for candidate in candidates:
            if self.enqueue(candidate):
                added += 1
        return added

    def enqueue_from_findings(
        self,
        findings: Iterable[FindingLike],
        *,
        signatures: LiveSignatureSet | None = None,
    ) -> list[ContainmentCandidate]:
        created = findings_to_candidates(findings, signatures=signatures)
        accepted: list[ContainmentCandidate] = []
        for candidate in created:
            if self.enqueue(candidate):
                accepted.append(candidate)
        return accepted

    def pop_pending(self) -> ContainmentCandidate | None:
        with self._lock:
            if not self._pending:
                return None
            candidate = self._pending.pop(0)
            return replace(candidate, offer_status="offered")

    def peek_pending(self) -> list[ContainmentCandidate]:
        with self._lock:
            return list(self._pending)

    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def mark_path_seen(self, path: str) -> None:
        with self._lock:
            self._seen_paths.add(_normalize_path_text(path))

    def clear(self) -> None:
        with self._lock:
            self._pending.clear()
            self._seen_paths.clear()


# Process-global queue used by LiveThreatMonitor + tray offer loop.
_DEFAULT_QUEUE = ContainmentOfferQueue()


def default_containment_queue() -> ContainmentOfferQueue:
    return _DEFAULT_QUEUE
