"""
Local machine mirror authority (local wins vs GitHub).

The user's on-machine mirror / backup is the source of truth. GitHub ``main``
and release assets are cross-checked before any remote apply. Remote changes
apply only when they **match** the local authority record **or** the user gives
**explicit** approval. There is no silent trust of GitHub.

AAHP-45 owns the fuller Windows mirror/backup tooling and docs
(``docs/local-mirror-authority.md`` in the Project store). This module is the
shared gate surface used by the tray updater (``authority_allows_remote_apply``).

Default mirror root (Windows)::

    %LOCALAPPDATA%\\AntiAIHacker\\local_mirror\\

Override with env ``ANTI_AI_HACKER_LOCAL_MIRROR``.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from anti_ai_hacker.bots.paths import app_data_dir

AUTHORITY_FILENAME = "authority.json"
MIRROR_DIRNAME = "local_mirror"


@dataclass(frozen=True)
class AuthorityDecision:
    """Result of a local-vs-remote authority check."""

    allowed: bool
    matches_local: bool
    requires_explicit_approval: bool
    reason: str
    local_tag: str = ""
    local_digest: str = ""
    remote_tag: str = ""
    remote_digest: str = ""


def local_mirror_dir() -> Path:
    override = os.environ.get("ANTI_AI_HACKER_LOCAL_MIRROR", "").strip()
    if override:
        path = Path(override)
    else:
        path = app_data_dir() / MIRROR_DIRNAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def authority_path() -> Path:
    return local_mirror_dir() / AUTHORITY_FILENAME


def _normalize_digest(digest: str | None) -> str:
    text = (digest or "").strip().lower()
    if text.startswith("sha256:"):
        text = text.split(":", 1)[1]
    return text


def load_authority() -> dict[str, Any]:
    path = authority_path()
    if not path.is_file():
        return {
            "schema": 1,
            "authoritative": "local",
            "assets": {},
            "updated_epoch": 0,
        }
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return {
            "schema": 1,
            "authoritative": "local",
            "assets": {},
            "updated_epoch": 0,
        }
    assets = raw.get("assets") if isinstance(raw.get("assets"), dict) else {}
    return {
        "schema": int(raw.get("schema") or 1),
        "authoritative": "local",
        "assets": assets,
        "updated_epoch": float(raw.get("updated_epoch") or 0),
        "notes": str(raw.get("notes") or ""),
    }


def save_authority(doc: dict[str, Any]) -> Path:
    path = authority_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": int(doc.get("schema") or 1),
        "authoritative": "local",
        "assets": doc.get("assets") if isinstance(doc.get("assets"), dict) else {},
        "updated_epoch": float(doc.get("updated_epoch") or time.time()),
        "notes": str(doc.get("notes") or ""),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def record_local_asset(
    *,
    name: str,
    tag: str,
    digest: str | None = None,
    size: int | None = None,
    source: str = "local",
) -> dict[str, Any]:
    """Record a locally trusted asset (mirror sync or post-approve install)."""
    doc = load_authority()
    assets = dict(doc.get("assets") or {})
    assets[name] = {
        "tag": str(tag or "").strip(),
        "digest": _normalize_digest(digest),
        "size": int(size or 0),
        "source": source,
        "recorded_epoch": time.time(),
    }
    doc["assets"] = assets
    doc["updated_epoch"] = time.time()
    save_authority(doc)
    return doc


def digest_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def record_local_file(
    path: Path,
    *,
    tag: str,
    name: str | None = None,
    source: str = "local-file",
) -> dict[str, Any]:
    """Hash a local file into the authority manifest."""
    asset_name = name or path.name
    digest = digest_file(path)
    return record_local_asset(
        name=asset_name,
        tag=tag,
        digest=digest,
        size=path.stat().st_size,
        source=source,
    )


def authority_allows_remote_apply(
    *,
    remote_tag: str,
    remote_name: str,
    remote_digest: str | None = None,
    remote_size: int | None = None,
    user_approved: bool = False,
) -> AuthorityDecision:
    """
    Gate any remote (GitHub) apply against the local authority mirror.

    - **Match** (same tag; digest when both sides have one) → allowed without
      override flag (caller still must prompt — no silent install).
    - **Mismatch / no local record** → allowed only when ``user_approved=True``.
    - Never silently trusts GitHub ``main`` or releases.
    """
    remote_tag = str(remote_tag or "").strip()
    remote_name = str(remote_name or "").strip()
    remote_dig = _normalize_digest(remote_digest)
    doc = load_authority()
    local = (doc.get("assets") or {}).get(remote_name)
    if not isinstance(local, dict) or not local:
        reason = (
            f"No local authority record for {remote_name or 'asset'}; "
            "local mirror is authoritative — GitHub is not trusted by default."
        )
        if user_approved:
            return AuthorityDecision(
                allowed=True,
                matches_local=False,
                requires_explicit_approval=True,
                reason=reason + " Explicit user approval granted.",
                remote_tag=remote_tag,
                remote_digest=remote_dig,
            )
        return AuthorityDecision(
            allowed=False,
            matches_local=False,
            requires_explicit_approval=True,
            reason=reason,
            remote_tag=remote_tag,
            remote_digest=remote_dig,
        )

    local_tag = str(local.get("tag") or "").strip()
    local_dig = _normalize_digest(str(local.get("digest") or ""))
    tag_match = bool(local_tag) and local_tag == remote_tag
    digest_match = True
    if local_dig and remote_dig:
        digest_match = local_dig == remote_dig
    elif local_dig and not remote_dig:
        # Local has a digest; remote did not publish one → not a full match.
        digest_match = False

    size_match = True
    local_size = int(local.get("size") or 0)
    if local_size and remote_size:
        size_match = local_size == int(remote_size)

    matches = bool(tag_match and digest_match and size_match)
    if matches:
        return AuthorityDecision(
            allowed=True,
            matches_local=True,
            requires_explicit_approval=False,
            reason=f"Remote {remote_name}@{remote_tag} matches local authority mirror.",
            local_tag=local_tag,
            local_digest=local_dig,
            remote_tag=remote_tag,
            remote_digest=remote_dig,
        )

    parts = []
    if not tag_match:
        parts.append(f"tag local={local_tag or '(none)'} remote={remote_tag or '(none)'}")
    if not digest_match:
        parts.append("digest mismatch or remote digest missing")
    if not size_match:
        parts.append(f"size local={local_size} remote={remote_size}")
    reason = (
        "Local authority mirror does not match GitHub remote ("
        + "; ".join(parts)
        + "). Local wins unless you explicitly approve."
    )
    if user_approved:
        return AuthorityDecision(
            allowed=True,
            matches_local=False,
            requires_explicit_approval=True,
            reason=reason + " Explicit user approval granted.",
            local_tag=local_tag,
            local_digest=local_dig,
            remote_tag=remote_tag,
            remote_digest=remote_dig,
        )
    return AuthorityDecision(
        allowed=False,
        matches_local=False,
        requires_explicit_approval=True,
        reason=reason,
        local_tag=local_tag,
        local_digest=local_dig,
        remote_tag=remote_tag,
        remote_digest=remote_dig,
    )
