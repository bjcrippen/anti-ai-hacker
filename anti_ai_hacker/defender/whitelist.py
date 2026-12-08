"""
Trusted-app whitelist: known-good processes and publishers bypass
classification / quarantine.

Persists under LocalAppData as trusted_apps.json:
  - apps: exe basenames
  - publishers: Authenticode / CompanyName substring patterns
  - session_apps: in-memory only (Allow once this run)

Defaults cover Windows system processes, common apps, Steam client,
discovered Steam games, and vendor publisher patterns (see publishers.py).
"""

from __future__ import annotations

import json
import os
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from anti_ai_hacker.defender.publishers import (
    DEFAULT_TRUSTED_PUBLISHER_PATTERNS,
    PUBLISHER_SOURCES_DOC,
    publisher_matches,
)
from anti_ai_hacker.defender.steam_apps import steam_whitelist_entries

# Default Windows system + common legitimate apps (exe names, case-insensitive).
DEFAULT_TRUSTED_APPS: tuple[str, ...] = (
    # Core Windows / shell
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "conhost.exe",
    "dllhost.exe",
    "userinit.exe",
    "ctfmon.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "taskmgr.exe",
    "mmc.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "werfault.exe",
    "smartscreen.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "nissrv.exe",
    # Common user apps
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "outlook.exe",
    "excel.exe",
    "winword.exe",
    "powerpnt.exe",
    "onenote.exe",
    "teams.exe",
    "ms-teams.exe",
    "code.exe",
    "slack.exe",
    "spotify.exe",
    "onedrive.exe",
    "dropbox.exe",
    "notepad.exe",
    "notepad++.exe",
    "calc.exe",
    "calculator.exe",
)

_lock = threading.RLock()
_session_apps: set[str] = set()
_session_publishers: set[str] = set()
_cache: "TrustConfig | None" = None


@dataclass
class TrustConfig:
    apps: list[str] = field(default_factory=list)
    publishers: list[str] = field(default_factory=list)
    note: str = (
        "Trusted apps and publishers bypass classifier and quarantine buffer. "
        f"Publisher pattern sources: {PUBLISHER_SOURCES_DOC}"
    )


def whitelist_path() -> Path:
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "AntiAIHacker" / "trusted_apps.json"
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "trusted_apps.json"
    return Path.cwd() / "trusted_apps.json"


def default_apps() -> list[str]:
    apps = {a.lower() for a in DEFAULT_TRUSTED_APPS}
    apps.update(steam_whitelist_entries())
    return sorted(apps)


def default_publishers() -> list[str]:
    return sorted({p.lower() for p in DEFAULT_TRUSTED_PUBLISHER_PATTERNS})


def _invalidate() -> None:
    global _cache
    _cache = None


def load_trust_config(*, refresh: bool = False) -> TrustConfig:
    global _cache
    with _lock:
        if _cache is not None and not refresh:
            return _cache
        path = whitelist_path()
        if not path.is_file():
            cfg = TrustConfig(apps=default_apps(), publishers=default_publishers())
            save_trust_config(cfg)
            _cache = cfg
            return cfg
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                apps = sorted({str(a).lower() for a in raw})
                pubs = default_publishers()
            elif isinstance(raw, dict):
                apps = sorted({str(a).lower() for a in (raw.get("apps") or [])})
                pubs_raw = raw.get("publishers")
                if pubs_raw is None:
                    pubs = default_publishers()
                else:
                    pubs = sorted({str(p).lower() for p in pubs_raw})
            else:
                cfg = TrustConfig(apps=default_apps(), publishers=default_publishers())
                save_trust_config(cfg)
                _cache = cfg
                return cfg
            # Ensure Steam defaults remain present even on older files.
            merged = set(apps)
            merged.update(a.lower() for a in steam_whitelist_entries())
            cfg = TrustConfig(apps=sorted(merged), publishers=pubs)
            _cache = cfg
            return cfg
        except (OSError, json.JSONDecodeError, TypeError):
            cfg = TrustConfig(apps=default_apps(), publishers=default_publishers())
            save_trust_config(cfg)
            _cache = cfg
            return cfg


def save_trust_config(cfg: TrustConfig) -> Path:
    path = whitelist_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    cleaned_apps = sorted({str(a).strip().lower() for a in cfg.apps if str(a).strip()})
    cleaned_pubs = sorted(
        {str(p).strip().lower() for p in cfg.publishers if str(p).strip()}
    )
    cfg.apps = cleaned_apps
    cfg.publishers = cleaned_pubs
    path.write_text(
        json.dumps(
            {
                "apps": cleaned_apps,
                "publishers": cleaned_pubs,
                "note": cfg.note,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    _invalidate()
    with _lock:
        global _cache
        _cache = TrustConfig(apps=list(cleaned_apps), publishers=list(cleaned_pubs), note=cfg.note)
    return path


# Back-compat helpers used by earlier scaffolding / tray.
def load_whitelist() -> list[str]:
    return list(load_trust_config().apps)


def save_whitelist(apps: list[str]) -> Path:
    cfg = load_trust_config()
    cfg.apps = list(apps)
    return save_trust_config(cfg)


def load_publishers() -> list[str]:
    return list(load_trust_config().publishers)


def save_publishers(publishers: list[str]) -> Path:
    cfg = load_trust_config()
    cfg.publishers = list(publishers)
    return save_trust_config(cfg)


def add_app(name: str) -> list[str]:
    cfg = load_trust_config(refresh=True)
    n = name.strip().lower()
    if n and n not in cfg.apps:
        cfg.apps.append(n)
        save_trust_config(cfg)
    return load_whitelist()


def remove_app(name: str) -> list[str]:
    n = name.strip().lower()
    cfg = load_trust_config(refresh=True)
    cfg.apps = [a for a in cfg.apps if a != n and Path(a).name != Path(n).name]
    save_trust_config(cfg)
    return cfg.apps


def add_publisher(pattern: str) -> list[str]:
    cfg = load_trust_config(refresh=True)
    p = pattern.strip().lower()
    if p and p not in cfg.publishers:
        cfg.publishers.append(p)
        save_trust_config(cfg)
    return load_publishers()


def remove_publisher(pattern: str) -> list[str]:
    p = pattern.strip().lower()
    cfg = load_trust_config(refresh=True)
    cfg.publishers = [x for x in cfg.publishers if x != p]
    save_trust_config(cfg)
    return cfg.publishers


def reset_to_defaults() -> TrustConfig:
    with _lock:
        _session_apps.clear()
        _session_publishers.clear()
    cfg = TrustConfig(apps=default_apps(), publishers=default_publishers())
    save_trust_config(cfg)
    return cfg


def allow_session_app(name: str) -> None:
    n = name.strip().lower()
    if n:
        with _lock:
            _session_apps.add(n)
            _session_apps.add(Path(n).name)


def allow_session_publisher(publisher: str) -> None:
    p = publisher.strip().lower()
    if p:
        with _lock:
            _session_publishers.add(p)


def clear_session_allows() -> None:
    with _lock:
        _session_apps.clear()
        _session_publishers.clear()


def session_apps() -> list[str]:
    with _lock:
        return sorted(_session_apps)


def is_app_listed(process_name: str | None, apps: list[str] | None = None) -> bool:
    if not process_name:
        return False
    allow = apps if apps is not None else load_whitelist()
    name = process_name.strip().lower()
    base = Path(name).name
    with _lock:
        if name in _session_apps or base in _session_apps:
            return True
    return name in allow or base in allow


def is_publisher_trusted(
    publisher: str | None,
    patterns: list[str] | None = None,
) -> bool:
    if not publisher:
        return False
    text = publisher.strip().lower()
    with _lock:
        for s in _session_publishers:
            if s and s in text:
                return True
    pats = patterns if patterns is not None else load_publishers()
    return publisher_matches(publisher, pats)


def is_trusted(
    process_name: str | None = None,
    publisher: str | None = None,
    apps: list[str] | None = None,
    publishers: list[str] | None = None,
) -> bool:
    """True if process basename or publisher pattern is trusted."""
    if is_app_listed(process_name, apps):
        return True
    if is_publisher_trusted(publisher, publishers):
        return True
    return False


def extract_publisher(metadata: dict | None) -> str | None:
    if not metadata:
        return None
    for key in (
        "publisher",
        "signer",
        "company",
        "company_name",
        "CompanyName",
        "authenticode_subject",
        "subject",
    ):
        val = metadata.get(key)
        if val:
            return str(val)
    return None
