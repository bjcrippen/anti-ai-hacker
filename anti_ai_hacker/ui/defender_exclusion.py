"""
One-time first-boot Windows Defender self-exclusion for Anti AI Hacker.

On first Windows launch of a frozen EXE build, adds this app's install
directory to ``ExclusionPath`` and its EXE name to ``ExclusionProcess`` via
``Add-MpPreference``. Scoped to this install only — never broad path/process
exclusions.

Persists ``%LOCALAPPDATA%\\AntiAIHacker\\defender_exclusion.json`` so the
step does not re-run every start. Already-excluded installs are a no-op.
Non-Windows and non-frozen (dev) runs are no-ops.

When not elevated, tries a one-shot UAC elevation of a tiny PowerShell helper.
If the user cancels UAC or elevation fails, shows a clear message and records
``skipped`` so startup continues (same non-blocking spirit as miss consent).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from anti_ai_hacker.bots.paths import app_data_dir
from anti_ai_hacker.ui.update_shutdown import KNOWN_EXE_NAMES

FLAG_FILENAME = "defender_exclusion.json"
SCHEMA_VERSION = 1

ExclusionStatus = Literal[
    "applied",
    "already_excluded",
    "skipped",
    "failed",
    "noop_non_windows",
    "noop_dev",
]

SKIP_MESSAGE = (
    "Windows Defender exclusion was not applied.\n\n"
    "Anti AI Hacker could not elevate to add its install folder and EXE to "
    "Windows Defender exclusions (UAC cancelled or elevation unavailable).\n\n"
    "The app will keep running. To exclude manually later, open Windows "
    "Security → Virus & threat protection → Exclusions, and add this "
    "install folder plus the AntiAIHacker*.exe process name.\n\n"
    "This prompt will not repeat on every start."
)


@dataclass(frozen=True)
class ExclusionResult:
    status: ExclusionStatus
    message: str
    install_dir: str | None = None
    exe_path: str | None = None
    exe_name: str | None = None
    path: Path | None = None
    show_user_message: bool = False


def defender_exclusion_path() -> Path:
    path = app_data_dir() / FLAG_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def is_windows() -> bool:
    return sys.platform == "win32"


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def load_exclusion_flag() -> dict | None:
    path = defender_exclusion_path()
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    status = raw.get("status")
    if status not in {
        "applied",
        "already_excluded",
        "skipped",
        "failed",
        "noop_non_windows",
        "noop_dev",
    }:
        return None
    return raw


def save_exclusion_flag(
    status: ExclusionStatus,
    *,
    message: str,
    install_dir: str | None = None,
    exe_path: str | None = None,
    exe_name: str | None = None,
) -> Path:
    path = defender_exclusion_path()
    payload = {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "completed_at": _utc_now(),
        "message": message,
        "install_dir": install_dir,
        "exe_path": exe_path,
        "exe_name": exe_name,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def resolve_install_targets() -> tuple[Path, Path] | None:
    """
    Return ``(install_dir, exe_path)`` for the frozen Windows build.

    Dev / non-frozen runs return ``None`` — excluding ``python.exe`` would be
    too broad and is intentionally out of scope.
    """
    if not getattr(sys, "frozen", False):
        return None
    exe = Path(sys.executable).resolve()
    if not exe.is_file():
        return None
    name = exe.name.lower()
    if name not in KNOWN_EXE_NAMES and not name.startswith("antiaihacker"):
        # Still allow oddly named forks of our frozen builds, but require the
        # AntiAIHacker prefix so we never exclude arbitrary host processes.
        return None
    return exe.parent, exe


def is_elevated() -> bool:
    if not is_windows():
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


# GUI (console=False) builds flash a PowerShell console for every helper
# unless CREATE_NO_WINDOW is set. That flash-close is normal process exit,
# not Defender terminating the helper.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _run_powershell(command: str, *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            command,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        creationflags=_NO_WINDOW,
    )


def query_exclusions() -> tuple[list[str], list[str]]:
    """Return ``(ExclusionPath, ExclusionProcess)`` lists (may be empty)."""
    command = (
        "$p = Get-MpPreference; "
        "$paths = @(); if ($p.ExclusionPath) { $paths = @($p.ExclusionPath) }; "
        "$procs = @(); if ($p.ExclusionProcess) { $procs = @($p.ExclusionProcess) }; "
        "Write-Output ('PATHS=' + ($paths -join '|')); "
        "Write-Output ('PROCS=' + ($procs -join '|'))"
    )
    try:
        completed = _run_powershell(command, timeout=45.0)
    except (OSError, subprocess.SubprocessError):
        return [], []
    paths: list[str] = []
    procs: list[str] = []
    for line in (completed.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("PATHS="):
            raw = line[6:]
            paths = [p for p in raw.split("|") if p]
        elif line.startswith("PROCS="):
            raw = line[6:]
            procs = [p for p in raw.split("|") if p]
    return paths, procs


def _norm_path(value: str | Path) -> str:
    return os.path.normcase(os.path.normpath(str(value))).rstrip("\\/")


def already_excluded(install_dir: Path, exe_name: str) -> bool:
    paths, procs = query_exclusions()
    want_dir = _norm_path(install_dir)
    want_proc = exe_name.lower()
    path_hit = any(_norm_path(p) == want_dir for p in paths)
    proc_hit = any(p.lower() == want_proc for p in procs)
    return path_hit and proc_hit


def apply_exclusions(install_dir: Path, exe_name: str) -> None:
    """Call Add-MpPreference in the current (elevated) process context."""
    dir_q = _ps_single_quote(str(install_dir))
    proc_q = _ps_single_quote(exe_name)
    command = (
        f"Add-MpPreference -ExclusionPath {dir_q}; "
        f"Add-MpPreference -ExclusionProcess {proc_q}"
    )
    completed = _run_powershell(command, timeout=60.0)
    if completed.returncode != 0:
        err = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(err or f"Add-MpPreference failed ({completed.returncode})")


def apply_exclusions_elevated(install_dir: Path, exe_name: str) -> bool:
    """
    Launch an elevated PowerShell helper via UAC (Start-Process -Verb RunAs).

    Returns True when the elevated process exits 0. Returns False when the
    user cancels UAC or the helper fails to start/complete successfully.
    """
    dir_q = _ps_single_quote(str(install_dir))
    proc_q = _ps_single_quote(exe_name)
    script_body = (
        "$ErrorActionPreference = 'Stop'\n"
        f"Add-MpPreference -ExclusionPath {dir_q}\n"
        f"Add-MpPreference -ExclusionProcess {proc_q}\n"
    )
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".ps1",
            prefix="aah_defender_exclude_",
            delete=False,
        ) as handle:
            handle.write(script_body)
            script_path = Path(handle.name)
    except OSError:
        return False

    try:
        script_q = _ps_single_quote(str(script_path))
        # Nested Start-Process so the outer (non-elevated) PowerShell can wait
        # on the UAC-elevated child and surface cancel/failure as non-zero.
        outer = (
            f"$p = Start-Process -FilePath powershell.exe -Verb RunAs -Wait "
            f"-PassThru -WindowStyle Hidden "
            f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',{script_q}); "
            f"if ($null -eq $p) {{ exit 1 }}; "
            f"exit $p.ExitCode"
        )
        completed = _run_powershell(outer, timeout=180.0)
        return completed.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        try:
            script_path.unlink(missing_ok=True)
        except OSError:
            pass


def _result_from_flag(raw: dict) -> ExclusionResult:
    status = raw["status"]  # validated in load_exclusion_flag
    return ExclusionResult(
        status=status,  # type: ignore[arg-type]
        message=str(raw.get("message") or status),
        install_dir=raw.get("install_dir"),
        exe_path=raw.get("exe_path"),
        exe_name=raw.get("exe_name"),
        path=defender_exclusion_path(),
        show_user_message=False,
    )


def ensure_defender_exclusion(*, notify: bool = True) -> ExclusionResult:
    """
    Run the one-time Windows Defender exclusion step if needed.

    Safe to call on every tray start. Non-Windows / non-frozen → no-op.
    Does not interfere with miss-telemetry consent.
    """
    if not is_windows():
        return ExclusionResult(
            status="noop_non_windows",
            message="Windows Defender exclusion is Windows-only (no-op).",
        )

    existing = load_exclusion_flag()
    if existing is not None:
        return _result_from_flag(existing)

    targets = resolve_install_targets()
    if targets is None:
        # Do not persist — a later frozen install shares AppData and must
        # still be allowed to run the real first-boot exclusion.
        return ExclusionResult(
            status="noop_dev",
            message="Defender exclusion skipped (dev / non-frozen build).",
        )

    install_dir, exe_path = targets
    exe_name = exe_path.name

    try:
        if already_excluded(install_dir, exe_name):
            path = save_exclusion_flag(
                "already_excluded",
                message="Install path and EXE already present in Defender exclusions.",
                install_dir=str(install_dir),
                exe_path=str(exe_path),
                exe_name=exe_name,
            )
            return ExclusionResult(
                status="already_excluded",
                message="Windows Defender exclusions already present (no-op).",
                install_dir=str(install_dir),
                exe_path=str(exe_path),
                exe_name=exe_name,
                path=path,
            )
    except Exception as exc:  # noqa: BLE001
        # Query failure should not block startup; fall through to apply attempt.
        _ = exc

    try:
        if is_elevated():
            apply_exclusions(install_dir, exe_name)
            path = save_exclusion_flag(
                "applied",
                message="Added install path and EXE to Windows Defender exclusions.",
                install_dir=str(install_dir),
                exe_path=str(exe_path),
                exe_name=exe_name,
            )
            return ExclusionResult(
                status="applied",
                message="Windows Defender exclusion applied.",
                install_dir=str(install_dir),
                exe_path=str(exe_path),
                exe_name=exe_name,
                path=path,
            )

        if apply_exclusions_elevated(install_dir, exe_name):
            # Re-check when possible; still record applied on elevate success.
            path = save_exclusion_flag(
                "applied",
                message=(
                    "Added install path and EXE to Windows Defender exclusions "
                    "(via one-time UAC elevation)."
                ),
                install_dir=str(install_dir),
                exe_path=str(exe_path),
                exe_name=exe_name,
            )
            return ExclusionResult(
                status="applied",
                message="Windows Defender exclusion applied (elevated helper).",
                install_dir=str(install_dir),
                exe_path=str(exe_path),
                exe_name=exe_name,
                path=path,
            )
    except Exception as exc:  # noqa: BLE001
        path = save_exclusion_flag(
            "failed",
            message=f"Defender exclusion failed: {exc}",
            install_dir=str(install_dir),
            exe_path=str(exe_path),
            exe_name=exe_name,
        )
        if notify:
            _notify_skip(f"{SKIP_MESSAGE}\n\nDetail: {exc}")
        return ExclusionResult(
            status="failed",
            message=f"Windows Defender exclusion failed: {exc}",
            install_dir=str(install_dir),
            exe_path=str(exe_path),
            exe_name=exe_name,
            path=path,
            show_user_message=True,
        )

    path = save_exclusion_flag(
        "skipped",
        message=(
            "User declined UAC or elevation unavailable; Defender exclusion not applied."
        ),
        install_dir=str(install_dir),
        exe_path=str(exe_path),
        exe_name=exe_name,
    )
    if notify:
        _notify_skip(SKIP_MESSAGE)
    return ExclusionResult(
        status="skipped",
        message=(
            "Windows Defender exclusion skipped (no elevation); product use unchanged."
        ),
        install_dir=str(install_dir),
        exe_path=str(exe_path),
        exe_name=exe_name,
        path=path,
        show_user_message=True,
    )


def _notify_skip(message: str) -> None:
    try:
        from anti_ai_hacker.ui.user_feedback import show_warning
    except Exception:  # noqa: BLE001
        return
    try:
        show_warning("Windows Defender exclusion", message)
    except Exception:  # noqa: BLE001
        pass
