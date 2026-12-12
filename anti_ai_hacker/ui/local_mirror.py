"""
Local machine mirror authority (local wins vs GitHub).

The user's on-machine mirror / backup is the source of truth. GitHub ``main``
and release assets are cross-checked before any remote apply. Remote changes
apply only when they **match** the local authority record **or** the user gives
**explicit** approval. There is no silent trust of GitHub.

Fuller Windows mirror/backup tooling lives in
``packaging/windows/Initialize-LocalMirror.ps1`` and
``Compare-LocalMirror.ps1``. Project doc:
``docs/local-mirror-authority.md`` (Project store).

The shared gate surface used by the tray updater is
``authority_allows_remote_apply`` (API name stable — extend, do not rename).

Default mirror root (Windows)::

    %LOCALAPPDATA%\\AntiAIHacker\\local_mirror\\

Optional EXE digest cache hint::

    C:\\dist\\

Override mirror root with env ``ANTI_AI_HACKER_LOCAL_MIRROR``
(also accepts ``ANTI_AI_HACKER_MIRROR_ROOT``).

Never print secrets (tokens, PEM, env key material).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from anti_ai_hacker import __version__
from anti_ai_hacker.bots.paths import app_data_dir

AUTHORITY_FILENAME = "authority.json"
MIRROR_DIRNAME = "local_mirror"
REPO_SNAPSHOT_DIRNAME = "repo_snapshot"
RUNTIME_SNAPSHOT_DIRNAME = "runtime_snapshot"
DIST_INDEX_DIRNAME = "dist_index"
DIST_CACHE_HINT = r"C:\dist"
GITHUB_REPO = "bjcrippen/anti-ai-hacker"
GITHUB_API = f"https://api.github.com/repos/{GITHUB_REPO}"
DEFAULT_REF = "main"
USER_AGENT = f"AntiAIHacker-LocalMirror/{__version__}"

# Repo paths cross-checked against GitHub main (relative to repo root).
REPO_KEY_PATHS: tuple[str, ...] = (
    "anti_ai_hacker/__init__.py",
    "anti_ai_hacker/defender/rules.py",
    "anti_ai_hacker/defender/detectors.py",
    "anti_ai_hacker/ui/app_updater.py",
    "anti_ai_hacker/ui/defender_exclusion.py",
    "anti_ai_hacker/ui/local_mirror.py",
    "anti_ai_hacker/ui/live_signatures.py",
    "anti_ai_hacker/ui/update_shutdown.py",
    "docs/RELEASE_NOTES.md",
    "packaging/windows/install.ps1",
    "packaging/windows/anti_ai_hacker_demo.iss",
    "packaging/windows/anti_ai_hacker_personal.iss",
    "packaging/windows/build_installer.ps1",
    "packaging/windows/Initialize-LocalMirror.ps1",
    "packaging/windows/Compare-LocalMirror.ps1",
)

RUNTIME_KEY_REL_PATHS: tuple[str, ...] = (
    "rule_overrides.json",
    "live_monitor.json",
    "bot_toggles.json",
    "app_update_state.json",
    "miss_consent.json",
    "guided_setup.json",
    "defender_exclusion.json",
)

_SECRET_NAME_RE = re.compile(
    r"(?i)(secret|token|passwd|password|credential|private.?key|\.pem|\.pfx|"
    r"\.p12|id_rsa|\.env|api[_-]?key|xai|oauth)"
)
_SECRET_VALUE_RE = re.compile(
    r"(?i)(bearer\s+[a-z0-9._\-]+|ghp_[a-z0-9]+|gho_[a-z0-9]+|"
    r"xai-[a-z0-9\-]+|sk-[a-z0-9]+)"
)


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


@dataclass
class CompareEntry:
    rel_path: str
    status: str  # match | local_only | remote_only | differ | skipped_secret
    local_sha256: str | None = None
    remote_sha256: str | None = None
    detail: str = ""


@dataclass
class CompareReport:
    ok: bool
    ref: str
    mirror_root: str
    checked_at: str
    entries: list[CompareEntry] = field(default_factory=list)
    unauthorized_remote_alterations: list[str] = field(default_factory=list)
    local_only: list[str] = field(default_factory=list)
    fetch_errors: list[str] = field(default_factory=list)
    match_count: int = 0
    evidence: str = "inconclusive"  # positive_ok | diverged | inconclusive | uninitialized
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "ref": self.ref,
            "mirror_root": self.mirror_root,
            "checked_at": self.checked_at,
            "match_count": self.match_count,
            "evidence": self.evidence,
            "unauthorized_remote_alterations": list(
                self.unauthorized_remote_alterations
            ),
            "local_only": list(self.local_only),
            "fetch_errors": list(self.fetch_errors),
            "message": self.message,
            "entries": [asdict(e) for e in self.entries],
        }


def local_mirror_dir() -> Path:
    override = (
        os.environ.get("ANTI_AI_HACKER_LOCAL_MIRROR", "").strip()
        or os.environ.get("ANTI_AI_HACKER_MIRROR_ROOT", "").strip()
    )
    if override:
        path = Path(override)
    else:
        path = app_data_dir() / MIRROR_DIRNAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def authority_path() -> Path:
    return local_mirror_dir() / AUTHORITY_FILENAME


def dist_cache_dir() -> Path:
    override = os.environ.get("ANTI_AI_HACKER_DIST_DIR", "").strip()
    if override:
        return Path(override)
    return Path(DIST_CACHE_HINT)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_digest(digest: str | None) -> str:
    text = (digest or "").strip().lower()
    if text.startswith("sha256:"):
        text = text.split(":", 1)[1]
    return text


def looks_secret_path(path: str | Path) -> bool:
    text = str(path).replace("\\", "/")
    name = Path(text).name
    if _SECRET_NAME_RE.search(name):
        return True
    if name.lower() in {"machine_lock.json", ".git-credentials"}:
        return True
    return False


def redact_text(text: str) -> str:
    return _SECRET_VALUE_RE.sub("[REDACTED]", text)


def digest_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_authority() -> dict[str, Any]:
    path = authority_path()
    if not path.is_file():
        return {
            "schema": 1,
            "authoritative": "local",
            "assets": {},
            "key_files": {},
            "updated_epoch": 0,
        }
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return {
            "schema": 1,
            "authoritative": "local",
            "assets": {},
            "key_files": {},
            "updated_epoch": 0,
        }
    assets = raw.get("assets") if isinstance(raw.get("assets"), dict) else {}
    key_files = raw.get("key_files") if isinstance(raw.get("key_files"), dict) else {}
    return {
        "schema": int(raw.get("schema") or 1),
        "authoritative": "local",
        "assets": assets,
        "key_files": key_files,
        "updated_epoch": float(raw.get("updated_epoch") or 0),
        "notes": str(raw.get("notes") or ""),
        "last_compare": raw.get("last_compare")
        if isinstance(raw.get("last_compare"), dict)
        else None,
        "pending_remote_approval": raw.get("pending_remote_approval"),
        "last_user_approval": raw.get("last_user_approval"),
        "product_version": str(raw.get("product_version") or ""),
        "mirror_root": str(raw.get("mirror_root") or ""),
        "dist_cache_hint": str(raw.get("dist_cache_hint") or DIST_CACHE_HINT),
    }


def save_authority(doc: dict[str, Any]) -> Path:
    path = authority_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": int(doc.get("schema") or 1),
        "authoritative": "local",
        "assets": doc.get("assets") if isinstance(doc.get("assets"), dict) else {},
        "key_files": doc.get("key_files")
        if isinstance(doc.get("key_files"), dict)
        else {},
        "updated_epoch": float(doc.get("updated_epoch") or time.time()),
        "notes": str(
            doc.get("notes")
            or (
                "Local machine copy is authoritative. GitHub is cross-checked "
                "only; remote changes require match or owner approval."
            )
        ),
        "product_version": str(doc.get("product_version") or __version__),
        "mirror_root": str(doc.get("mirror_root") or local_mirror_dir()),
        "dist_cache_hint": str(doc.get("dist_cache_hint") or DIST_CACHE_HINT),
        "github_repo": GITHUB_REPO,
        "default_ref": DEFAULT_REF,
    }
    if isinstance(doc.get("last_compare"), dict):
        payload["last_compare"] = doc["last_compare"]
    if doc.get("pending_remote_approval") is not None:
        payload["pending_remote_approval"] = doc.get("pending_remote_approval")
    if doc.get("last_user_approval") is not None:
        payload["last_user_approval"] = doc.get("last_user_approval")
    text = redact_text(json.dumps(payload, indent=2) + "\n")
    path.write_text(text, encoding="utf-8")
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

    - **Match** (same tag; digest/size require positive evidence on both sides)
      → allowed without override flag (caller still must prompt — no silent
      install). Missing digest/size on one side is **not** a match.
    - **Mismatch / no local record** → allowed only when ``user_approved=True``.
    - Never silently trusts GitHub ``main`` or releases.

    API name is stable (AAHP-44 / AAHP-45); extend behavior here, do not rename.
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
    # Positive evidence only: absence on one side is not a digest/size match.
    digest_match = True
    if local_dig and remote_dig:
        digest_match = local_dig == remote_dig
    elif local_dig and not remote_dig:
        digest_match = False
    elif remote_dig and not local_dig:
        digest_match = False

    size_match = True
    local_size = int(local.get("size") or 0)
    if local_size and remote_size:
        size_match = local_size == int(remote_size)
    elif remote_size and not local_size:
        size_match = False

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
        if local_dig and remote_dig:
            parts.append("digest mismatch")
        elif local_dig and not remote_dig:
            parts.append("remote digest missing while local recorded one")
        else:
            parts.append("local digest missing while remote provided one")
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


# ---------------------------------------------------------------------------
# Fuller mirror: key-file snapshot + GitHub main cross-reference (AAHP-45)
# ---------------------------------------------------------------------------


def discover_repo_root(start: Path | None = None) -> Path | None:
    """Best-effort find of a local git checkout (owner machine / CI)."""
    cur = (start or Path.cwd()).resolve()
    for candidate in [cur, *cur.parents]:
        if (candidate / "anti_ai_hacker" / "__init__.py").is_file() and (
            candidate / "packaging" / "windows"
        ).is_dir():
            return candidate
    pkg = Path(__file__).resolve().parents[2]
    if (pkg / "anti_ai_hacker" / "__init__.py").is_file():
        return pkg
    return None


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("ANTI_AI_HACKER_GH_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _http_json(url: str) -> Any:
    req = urllib.request.Request(url, headers=_github_headers())
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers=_github_headers())
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def fetch_github_file_sha256(rel_path: str, *, ref: str = DEFAULT_REF) -> str | None:
    """Fetch a blob from GitHub and hash decoded content. Never logs auth."""
    url = f"{GITHUB_API}/contents/{rel_path}?ref={ref}"
    try:
        payload = _http_json(url)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    if not isinstance(payload, dict):
        return None
    download = payload.get("download_url")
    if download:
        return sha256_bytes(_http_bytes(str(download)))
    import base64

    content = payload.get("content")
    if not isinstance(content, str):
        return None
    return sha256_bytes(base64.b64decode(content))


def snapshot_local(
    *,
    repo_root: Path | None = None,
    include_dist: bool = True,
    product_tag: str | None = None,
) -> dict[str, Any]:
    """
    Refresh the owner-machine local authority mirror.

    Copies key repo + AppData runtime files under ``local_mirror/``, records
    digests in ``authority.json`` (``key_files`` + EXE ``assets`` when
    ``C:\\dist`` is present). Skips secret-looking paths.
    """
    mroot = local_mirror_dir()
    repo_dir = mroot / REPO_SNAPSHOT_DIRNAME
    runtime_dir = mroot / RUNTIME_SNAPSHOT_DIRNAME
    repo_dir.mkdir(parents=True, exist_ok=True)
    runtime_dir.mkdir(parents=True, exist_ok=True)

    key_files: dict[str, Any] = {}
    repo = repo_root or discover_repo_root()
    tag = (product_tag or f"v{__version__}").strip()

    if repo is not None:
        for rel in REPO_KEY_PATHS:
            if looks_secret_path(rel):
                continue
            src = repo / rel
            if not src.is_file():
                continue
            dest = repo_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            digest = digest_file(dest)
            key_files[rel.replace("\\", "/")] = {
                "sha256": digest,
                "size": dest.stat().st_size,
                "source": "repo",
            }

    app = app_data_dir()
    for rel in RUNTIME_KEY_REL_PATHS:
        if looks_secret_path(rel):
            continue
        src = app / rel
        if not src.is_file():
            continue
        dest = runtime_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        key = f"runtime/{rel.replace(chr(92), '/')}"
        key_files[key] = {
            "sha256": digest_file(dest),
            "size": dest.stat().st_size,
            "source": "runtime",
        }

    dyn = app / "dynamic_patterns"
    if dyn.is_dir():
        for src in sorted(dyn.rglob("*")):
            if not src.is_file() or looks_secret_path(src):
                continue
            rel = src.relative_to(dyn).as_posix()
            dest = runtime_dir / "dynamic_patterns" / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            key_files[f"runtime/dynamic_patterns/{rel}"] = {
                "sha256": digest_file(dest),
                "size": dest.stat().st_size,
                "source": "runtime",
            }

    doc = load_authority()
    doc["key_files"] = key_files
    doc["product_version"] = __version__
    doc["mirror_root"] = str(mroot)
    doc["dist_cache_hint"] = DIST_CACHE_HINT
    doc["updated_epoch"] = time.time()
    doc["notes"] = (
        "Local machine copy is authoritative. GitHub is cross-checked only; "
        "remote changes require match or owner approval before apply."
    )
    save_authority(doc)

    if include_dist:
        dist = dist_cache_dir()
        if dist.is_dir():
            idx = mroot / DIST_INDEX_DIRNAME
            idx.mkdir(parents=True, exist_ok=True)
            for name in (
                "AntiAIHacker-Demo.exe",
                "AntiAIHacker-Personal.exe",
                "AntiAIHacker.exe",
            ):
                src = dist / name
                if not src.is_file():
                    continue
                digest = digest_file(src)
                (idx / f"{name}.sha256").write_text(digest + "\n", encoding="utf-8")
                record_local_asset(
                    name=name,
                    tag=tag,
                    digest=digest,
                    size=src.stat().st_size,
                    source="dist-cache",
                )

    return load_authority()


def compare_local_vs_github(
    *,
    ref: str = DEFAULT_REF,
    paths: Iterable[str] | None = None,
    fetch_remote: bool = True,
    remote_digests: dict[str, str] | None = None,
) -> CompareReport:
    """
    Cross-reference local mirror key files against GitHub ``main``.

    Flags unauthorized remote alterations when GitHub content differs from the
    local mirrored baseline. Local wins — do not apply without approval.
    """
    mroot = local_mirror_dir()
    doc = load_authority()
    local_map: dict[str, str] = {}
    for rel, meta in (doc.get("key_files") or {}).items():
        if isinstance(meta, dict) and meta.get("source") == "repo":
            digest = str(meta.get("sha256") or "")
            if digest:
                local_map[str(rel).replace("\\", "/")] = digest

    snap = mroot / REPO_SNAPSHOT_DIRNAME
    track = list(paths) if paths is not None else list(REPO_KEY_PATHS)
    for rel in track:
        live = snap / rel
        if live.is_file() and not looks_secret_path(rel):
            local_map[rel.replace("\\", "/")] = digest_file(live)

    entries: list[CompareEntry] = []
    unauthorized: list[str] = []
    local_only: list[str] = []
    fetch_errors: list[str] = []
    matches = 0
    remote_map = dict(remote_digests or {})

    for rel in track:
        rel_n = rel.replace("\\", "/")
        if looks_secret_path(rel_n):
            entries.append(
                CompareEntry(
                    rel_path=rel_n,
                    status="skipped_secret",
                    detail="secret-looking path excluded",
                )
            )
            continue
        local_sha = local_map.get(rel_n)
        remote_sha: str | None = remote_map.get(rel_n)
        if remote_sha is None and fetch_remote:
            try:
                remote_sha = fetch_github_file_sha256(rel_n, ref=ref)
            except Exception as exc:  # noqa: BLE001
                # Network/API failure is inconclusive — never invent a diverge.
                entries.append(
                    CompareEntry(
                        rel_path=rel_n,
                        status="fetch_error",
                        local_sha256=local_sha,
                        detail=f"remote fetch failed: {type(exc).__name__}",
                    )
                )
                fetch_errors.append(rel_n)
                continue

        if local_sha and remote_sha and local_sha == remote_sha:
            matches += 1
            entries.append(
                CompareEntry(
                    rel_path=rel_n,
                    status="match",
                    local_sha256=local_sha,
                    remote_sha256=remote_sha,
                )
            )
        elif local_sha and remote_sha and local_sha != remote_sha:
            unauthorized.append(rel_n)
            entries.append(
                CompareEntry(
                    rel_path=rel_n,
                    status="differ",
                    local_sha256=local_sha,
                    remote_sha256=remote_sha,
                    detail="GitHub content differs from local authority mirror",
                )
            )
        elif local_sha and not remote_sha:
            local_only.append(rel_n)
            entries.append(
                CompareEntry(
                    rel_path=rel_n,
                    status="local_only",
                    local_sha256=local_sha,
                    detail="present locally; missing on remote ref",
                )
            )
        elif remote_sha and not local_sha:
            unauthorized.append(rel_n)
            entries.append(
                CompareEntry(
                    rel_path=rel_n,
                    status="remote_only",
                    remote_sha256=remote_sha,
                    detail="on GitHub but not in local mirror — untrusted until approved",
                )
            )
        else:
            # Both absent — abstain for this path; never invent match or diverge.
            entries.append(
                CompareEntry(
                    rel_path=rel_n,
                    status="absent",
                    detail="not present in local mirror or remote",
                )
            )

    true_divergences = [e.rel_path for e in entries if e.status == "differ"]
    remote_only = [e.rel_path for e in entries if e.status == "remote_only"]
    # Positive evidence required: ok only with ≥1 digest match and no diverge /
    # remote_only / fetch errors. Empty mirror or network blips are not "OK".
    if not local_map and matches == 0:
        evidence = "uninitialized"
        ok = False
        message = (
            "Local mirror key-files empty — run Initialize-LocalMirror.ps1 "
            "(or python -m anti_ai_hacker.ui.local_mirror --snapshot) on the "
            "owner's Windows PC before trusting GitHub."
        )
    elif fetch_errors and not unauthorized:
        evidence = "inconclusive"
        ok = False
        message = (
            f"Mirror compare inconclusive: remote fetch failed for "
            f"{len(fetch_errors)} path(s). Retry on the owner PC — do not "
            f"treat this as match or unauthorized diverge."
        )
    elif unauthorized:
        evidence = "diverged"
        ok = False
        if true_divergences:
            message = (
                f"Unauthorized remote alterations vs local mirror "
                f"({len(true_divergences)} path(s) differ). Local wins — do not "
                f"apply GitHub changes without owner approval."
            )
        else:
            message = (
                f"GitHub has {len(remote_only)} tracked path(s) not present in the "
                f"local mirror. Local wins — seed the mirror from the owner "
                f"checkout or approve before trusting remote."
            )
    elif matches > 0:
        evidence = "positive_ok"
        ok = True
        message = (
            f"Local mirror matches GitHub {ref} for tracked key paths "
            f"({matches} positive digest match(es))."
        )
    else:
        evidence = "inconclusive"
        ok = False
        message = (
            "Mirror compare produced no positive digest matches. Absences are "
            "not a pass — re-run Initialize-LocalMirror.ps1 on the owner PC."
        )

    report = CompareReport(
        ok=ok,
        ref=ref,
        mirror_root=str(mroot),
        checked_at=_utc_now(),
        entries=entries,
        unauthorized_remote_alterations=unauthorized,
        local_only=local_only,
        fetch_errors=fetch_errors,
        match_count=matches,
        evidence=evidence,
        message=message,
    )
    doc = load_authority()
    doc["last_compare"] = {
        "at": report.checked_at,
        "ok": report.ok,
        "ref": ref,
        "match_count": report.match_count,
        "unauthorized_count": len(unauthorized),
        "fetch_error_count": len(fetch_errors),
        "evidence": evidence,
        "message": report.message,
    }
    # Only real divergences become pending approval — never fetch_error paths.
    if unauthorized:
        doc["pending_remote_approval"] = {
            "ref": ref,
            "paths": unauthorized,
            "detected_at": report.checked_at,
        }
    elif evidence in {"positive_ok", "inconclusive", "uninitialized"}:
        # Clear stale pending only after a conclusive positive match.
        if evidence == "positive_ok":
            doc["pending_remote_approval"] = None
    save_authority(doc)
    return report


def mirror_probe_evidence() -> dict[str, Any]:
    """
    Cloud/agent-safe probe of local-mirror reachability.

    Absences abstain: missing mirror path on a Cloud Agent VM is neither a
    pass nor a fail for merge/demo gates. Positive OK requires a readable
    ``authority.json`` with ``last_compare.evidence == positive_ok`` (and
    ``ok`` + ``match_count > 0``).
    """
    override = (
        os.environ.get("ANTI_AI_HACKER_LOCAL_MIRROR", "").strip()
        or os.environ.get("ANTI_AI_HACKER_MIRROR_ROOT", "").strip()
    )
    if override:
        mroot = Path(override)
    else:
        local = os.environ.get("LOCALAPPDATA", "").strip()
        if not local:
            return {
                "reachable": False,
                "evidence": "unavailable",
                "vote": "abstain",
                "reason": (
                    "No LOCALAPPDATA / ANTI_AI_HACKER_LOCAL_MIRROR on this host "
                    "(typical Cloud Agent). Mirror path absence abstains — "
                    "not a pass or fail."
                ),
            }
        mroot = Path(local) / "AntiAIHacker" / MIRROR_DIRNAME
    auth = mroot / AUTHORITY_FILENAME
    if not auth.is_file():
        return {
            "reachable": False,
            "evidence": "unavailable",
            "vote": "abstain",
            "mirror_root": str(mroot),
            "reason": (
                f"authority.json missing under {mroot}. Absence abstains; "
                "run Initialize-LocalMirror.ps1 on the owner Windows PC."
            ),
        }
    doc = load_authority()
    last = doc.get("last_compare") if isinstance(doc.get("last_compare"), dict) else {}
    evidence = str(last.get("evidence") or "")
    match_count = int(last.get("match_count") or 0)
    ok = bool(last.get("ok"))
    if evidence == "positive_ok" and ok and match_count > 0:
        vote = "pass"
    elif evidence == "diverged" or (
        last and ok is False and int(last.get("unauthorized_count") or 0) > 0
    ):
        vote = "fail"
        if not evidence:
            evidence = "diverged"
    elif not last:
        vote = "abstain"
        evidence = "missing_compare"
    else:
        vote = "abstain"
        if not evidence:
            evidence = "inconclusive"
    return {
        "reachable": True,
        "evidence": evidence,
        "vote": vote,
        "mirror_root": str(mroot),
        "match_count": match_count,
        "last_compare_ok": ok if last else None,
        "reason": last.get("message")
        if last
        else "authority.json present but no last_compare — abstain until Compare runs on PC.",
    }


def record_user_approval(
    *,
    paths: Iterable[str] | None = None,
    ref: str = DEFAULT_REF,
    note: str = "owner approved remote apply",
) -> dict[str, Any]:
    """Record explicit owner approval to apply specific remote key-file changes."""
    doc = load_authority()
    approved_paths = [p.replace("\\", "/") for p in (paths or [])]
    pending = doc.get("pending_remote_approval") or {}
    if not approved_paths and isinstance(pending, dict):
        approved_paths = list(pending.get("paths") or [])
    doc["last_user_approval"] = {
        "at": _utc_now(),
        "ref": ref,
        "paths": approved_paths,
        "note": redact_text(note),
    }
    if isinstance(pending, dict):
        pending_paths = set(pending.get("paths") or [])
        if not pending_paths or pending_paths.issubset(set(approved_paths)):
            doc["pending_remote_approval"] = None
    else:
        doc["pending_remote_approval"] = None
    save_authority(doc)
    return doc


def public_paths_doc() -> dict[str, str]:
    """Documented install/mirror paths for owner setup (no secrets)."""
    local = os.environ.get("LOCALAPPDATA") or r"%LOCALAPPDATA%"
    return {
        "app_data": str(Path(local) / "AntiAIHacker"),
        "mirror_root": str(Path(local) / "AntiAIHacker" / MIRROR_DIRNAME),
        "authority_json": str(
            Path(local) / "AntiAIHacker" / MIRROR_DIRNAME / AUTHORITY_FILENAME
        ),
        "dist_cache": DIST_CACHE_HINT,
        "install_demo_default": str(
            Path(local) / "Programs" / "AntiAIHackerDemo"
        ),
        "install_personal_default": str(
            Path(local) / "Programs" / "AntiAIHackerPersonal"
        ),
        "github_repo": GITHUB_REPO,
        "default_ref": DEFAULT_REF,
        "env_override": "ANTI_AI_HACKER_LOCAL_MIRROR",
        "gate_api": "anti_ai_hacker.ui.local_mirror.authority_allows_remote_apply",
        "project_merge_gate": "anti_ai_hacker.bots.pc_online_gate.evaluate_project_merge_gate",
        "probe_api": "anti_ai_hacker.ui.local_mirror.mirror_probe_evidence",
        "owner_pc_sync": "packaging/windows/Sync-LocalMirror.ps1",
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="anti-ai-hacker-local-mirror",
        description="Local mirror authority helpers. Never prints secret values.",
    )
    parser.add_argument(
        "--snapshot", action="store_true", help="Refresh local mirror from this machine"
    )
    parser.add_argument(
        "--compare", action="store_true", help="Compare local mirror vs GitHub main"
    )
    parser.add_argument(
        "--paths", action="store_true", help="Print documented Windows mirror paths"
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help=(
            "Cloud-safe reachability probe (absence abstains; does not sync "
            "%%LOCALAPPDATA%%)"
        ),
    )
    parser.add_argument(
        "--approve",
        action="store_true",
        help="Record owner approval for pending remote key-file alterations",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    parser.add_argument("--ref", default=DEFAULT_REF, help="GitHub ref (default: main)")
    args = parser.parse_args(argv)

    if args.paths:
        doc = public_paths_doc()
        if args.json:
            print(json.dumps(doc, indent=2))
        else:
            for key, value in doc.items():
                print(f"{key}: {value}")
        return 0

    if args.probe:
        probe = mirror_probe_evidence()
        if args.json:
            print(json.dumps(probe, indent=2))
        else:
            print(
                f"vote={probe.get('vote')} evidence={probe.get('evidence')} "
                f"reachable={probe.get('reachable')}"
            )
            print(probe.get("reason") or "")
        return 0

    if args.snapshot:
        authority = snapshot_local()
        if args.json:
            print(json.dumps(authority, indent=2))
        else:
            print(
                f"Mirror refreshed: {authority.get('mirror_root')} "
                f"({len(authority.get('key_files') or {})} key files, "
                f"{len(authority.get('assets') or {})} assets, "
                f"v{authority.get('product_version')})"
            )
        if not args.compare and not args.approve:
            return 0

    if args.compare:
        report = compare_local_vs_github(ref=args.ref)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(redact_text(report.message))
            for entry in report.entries:
                if entry.status == "match":
                    continue
                print(f"  [{entry.status}] {entry.rel_path}")
        if not args.approve:
            return 0 if report.ok else 2

    if args.approve:
        state = record_user_approval(ref=args.ref)
        if args.json:
            print(json.dumps(state.get("last_user_approval") or {}, indent=2))
        else:
            print("Recorded owner approval for pending remote alterations.")
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
