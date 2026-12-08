"""
Machine lock for personal builds.

First launch binds to a hardware fingerprint stored under LocalAppData.
Later launches must match; otherwise the app refuses to run.
There is no UI reset.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path

LOCK_FILENAME = "machine_lock.json"
FINGERPRINT_KEY = "fingerprint"
MISMATCH_MESSAGE = (
    "This personal build is locked to another machine and will not run here."
)


@dataclass(frozen=True)
class LockStatus:
    ok: bool
    fingerprint: str
    lock_path: Path
    bound: bool
    message: str


def lock_path() -> Path:
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "AntiAIHacker" / LOCK_FILENAME
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / LOCK_FILENAME
    return Path.cwd() / LOCK_FILENAME


def current_fingerprint() -> str:
    """Stable-ish hardware fingerprint (Windows-oriented, with fallbacks)."""
    parts: list[str] = [
        platform.system(),
        platform.machine(),
        platform.node(),
    ]
    parts.append(_windows_machine_guid())
    parts.append(_windows_bios_uuid())
    parts.append(_mac_addresses())
    blob = "|".join(p for p in parts if p)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def check_or_bind() -> LockStatus:
    path = lock_path()
    fp = current_fingerprint()
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            FINGERPRINT_KEY: fp,
            "bound_at": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
            "hostname": platform.node(),
            "note": "Personal build machine lock — not resettable from the app",
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return LockStatus(
            ok=True,
            fingerprint=fp,
            lock_path=path,
            bound=True,
            message="Machine lock bound to this computer",
        )

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        expected = str(raw.get(FINGERPRINT_KEY, ""))
    except (OSError, json.JSONDecodeError, TypeError):
        return LockStatus(
            ok=False,
            fingerprint=fp,
            lock_path=path,
            bound=False,
            message=MISMATCH_MESSAGE,
        )

    if not expected or expected != fp:
        return LockStatus(
            ok=False,
            fingerprint=fp,
            lock_path=path,
            bound=False,
            message=MISMATCH_MESSAGE,
        )
    return LockStatus(
        ok=True,
        fingerprint=fp,
        lock_path=path,
        bound=False,
        message="Machine lock OK",
    )


def _windows_machine_guid() -> str:
    if sys.platform != "win32":
        return ""
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
            return str(value)
    except OSError:
        return ""


def _windows_bios_uuid() -> str:
    if sys.platform != "win32":
        return ""
    try:
        # wmic is deprecated but still widely present; ignore failures.
        out = subprocess.check_output(
            ["wmic", "csproduct", "get", "UUID"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        lines = [ln.strip() for ln in out.splitlines() if ln.strip() and ln.strip().upper() != "UUID"]
        return lines[0] if lines else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _mac_addresses() -> str:
    try:
        node = uuid.getnode()
        return f"{node:012x}"
    except Exception:  # noqa: BLE001
        return ""
