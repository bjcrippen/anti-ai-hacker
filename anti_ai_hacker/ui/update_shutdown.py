"""
Graceful pre-update shutdown shared by demo and personal Windows builds.

Before an install/replace of AntiAIHacker*.exe:

1. Detect running AntiAIHacker processes
2. Request graceful stop (signal file) so the tray saves state, stops
   schedulers, and quits
3. Wait; force-stop leftovers if needed

Used by ``AppUpdateScheduler`` / ``apply_update_and_restart`` and by
``packaging/windows/Stop-AntiAIHacker.ps1`` (install scripts).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

from anti_ai_hacker import __version__
from anti_ai_hacker.bots.paths import app_data_dir

# Process image names we treat as "the app" (case-insensitive).
KNOWN_EXE_NAMES = frozenset(
    {
        "antiaihacker.exe",
        "antiaihacker-demo.exe",
        "antiaihacker-personal.exe",
    }
)

SIGNAL_FILENAME = "shutdown_requested.json"
PRE_UPDATE_STATE_FILENAME = "pre_update_state.json"
DEFAULT_GRACEFUL_WAIT_SEC = 15.0
POLL_INTERVAL_SEC = 0.4

# GUI (console=False) builds flash a visible console for every tasklist/taskkill
# unless CREATE_NO_WINDOW is set. Harmless 0 on non-Windows.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def candidate_app_data_dirs() -> list[Path]:
    """AppData roots for demo + personal/standard builds."""
    dirs: list[Path] = []
    local = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CONFIG_HOME")
    if local:
        for name in ("AntiAIHacker", "AntiAIHackerDemo"):
            dirs.append(Path(local) / name)
    try:
        primary = app_data_dir()
        if primary not in dirs:
            dirs.insert(0, primary)
    except Exception:  # noqa: BLE001
        pass
    # De-dupe while preserving order.
    seen: set[str] = set()
    out: list[Path] = []
    for path in dirs:
        key = str(path.resolve()) if path.exists() else str(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out or [app_data_dir()]


def updates_dir(base: Path | None = None) -> Path:
    root = base or app_data_dir()
    path = root / "updates"
    path.mkdir(parents=True, exist_ok=True)
    return path


def shutdown_signal_path(base: Path | None = None) -> Path:
    return updates_dir(base) / SIGNAL_FILENAME


def pre_update_state_path(base: Path | None = None) -> Path:
    return updates_dir(base) / PRE_UPDATE_STATE_FILENAME


def request_graceful_shutdown(
    *,
    reason: str = "pre-update",
    exclude_pid: int | None = None,
) -> list[Path]:
    """Write shutdown signal files under all known app-data roots."""
    payload = {
        "reason": reason,
        "requested_at": time.time(),
        "requested_by_pid": os.getpid(),
        "exclude_pid": exclude_pid,
        "version": __version__,
    }
    written: list[Path] = []
    for base in candidate_app_data_dirs():
        path = shutdown_signal_path(base)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        written.append(path)
    return written


def clear_shutdown_signal() -> None:
    for base in candidate_app_data_dirs():
        path = shutdown_signal_path(base)
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def is_shutdown_requested(*, ignore_own_request: bool = True) -> bool:
    """True when a shutdown signal file exists (optionally ignoring our own)."""
    my_pid = os.getpid()
    for base in candidate_app_data_dirs():
        path = shutdown_signal_path(base)
        if not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            return True
        if ignore_own_request and int(raw.get("requested_by_pid") or 0) == my_pid:
            # Still honor if another process should stop us via exclude_pid mismatch
            # — for in-process self-update the tray uses an explicit shutdown_hook.
            continue
        return True
    return False


def save_pre_update_state(
    status_snapshot: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> Path:
    """Persist status/state so the next launch can resume cleanly."""
    payload: dict[str, Any] = {
        "saved_at": time.time(),
        "version": __version__,
        "pid": os.getpid(),
        "flavor": (
            "personal"
            if os.environ.get("ANTI_AI_HACKER_PERSONAL") == "1"
            else "demo"
            if os.environ.get("ANTI_AI_HACKER_DEMO") == "1"
            else "standard"
        ),
        "status": status_snapshot or {},
    }
    if extra:
        payload["extra"] = extra
    path = pre_update_state_path()
    path.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    # Mirror into demo dir when present so install scripts find it either place.
    for base in candidate_app_data_dirs():
        if base == path.parent.parent:
            continue
        try:
            mirror = pre_update_state_path(base)
            mirror.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        except OSError:
            pass
    return path


def _parse_tasklist_csv(stdout: str) -> list[tuple[str, int]]:
    """Parse ``tasklist /FO CSV /NH`` → [(image_name, pid), ...]."""
    import csv
    from io import StringIO

    rows: list[tuple[str, int]] = []
    reader = csv.reader(StringIO(stdout))
    for row in reader:
        if len(row) < 2:
            continue
        name = (row[0] or "").strip().strip('"')
        pid_text = (row[1] or "").strip().strip('"')
        try:
            pid = int(pid_text)
        except ValueError:
            continue
        rows.append((name, pid))
    return rows


def list_running_antiaihacker_pids(
    *,
    exclude_pid: int | None = None,
) -> list[int]:
    """Return PIDs of running AntiAIHacker processes (Windows tasklist / best-effort)."""
    exclude = exclude_pid if exclude_pid is not None else -1
    found: list[int] = []

    if sys.platform.startswith("win"):
        try:
            completed = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                creationflags=_NO_WINDOW,
            )
            if completed.returncode == 0 and completed.stdout:
                for name, pid in _parse_tasklist_csv(completed.stdout):
                    if name.lower() not in KNOWN_EXE_NAMES:
                        continue
                    if pid == exclude or pid == os.getpid():
                        continue
                    found.append(pid)
                return sorted(set(found))
        except (OSError, subprocess.SubprocessError):
            pass

    # Non-Windows / fallback: optional psutil.
    try:
        import psutil  # type: ignore

        for proc in psutil.process_iter(["pid", "name"]):
            try:
                name = (proc.info.get("name") or "").lower()
                pid = int(proc.info.get("pid") or 0)
            except (TypeError, ValueError):
                continue
            if name not in KNOWN_EXE_NAMES:
                continue
            if pid == exclude or pid == os.getpid() or pid <= 0:
                continue
            found.append(pid)
    except Exception:  # noqa: BLE001
        pass
    return sorted(set(found))


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform.startswith("win"):
        try:
            completed = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                creationflags=_NO_WINDOW,
            )
            out = (completed.stdout or "").strip()
            if not out or "No tasks" in out or "INFO:" in out:
                return False
            return str(pid) in out
        except (OSError, subprocess.SubprocessError):
            return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def wait_for_pids_exit(pids: list[int], timeout_sec: float) -> list[int]:
    """Wait until PIDs exit; return still-alive PIDs."""
    deadline = time.time() + max(0.0, timeout_sec)
    remaining = list(pids)
    while remaining and time.time() < deadline:
        remaining = [pid for pid in remaining if _pid_alive(pid)]
        if not remaining:
            break
        time.sleep(POLL_INTERVAL_SEC)
    return [pid for pid in remaining if _pid_alive(pid)]


def force_stop_pids(pids: list[int]) -> list[int]:
    """Force-terminate PIDs; return those that could not be stopped."""
    failed: list[int] = []
    for pid in pids:
        if not _pid_alive(pid):
            continue
        if sys.platform.startswith("win"):
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                    creationflags=_NO_WINDOW,
                )
            except (OSError, subprocess.SubprocessError):
                failed.append(pid)
                continue
        else:
            try:
                os.kill(pid, 15)
            except OSError:
                failed.append(pid)
                continue
        time.sleep(0.2)
        if _pid_alive(pid):
            failed.append(pid)
    return failed


def stop_running_instances(
    *,
    exclude_pid: int | None = None,
    graceful_wait_sec: float = DEFAULT_GRACEFUL_WAIT_SEC,
    force: bool = True,
    reason: str = "pre-update",
) -> dict[str, Any]:
    """
    Detect running instances, request graceful quit, wait, optionally force-stop.

    Does not stop ``exclude_pid`` (typically the caller during self-update).
    """
    exclude = exclude_pid if exclude_pid is not None else os.getpid()
    pids = list_running_antiaihacker_pids(exclude_pid=exclude)
    signals = request_graceful_shutdown(reason=reason, exclude_pid=exclude)
    still = wait_for_pids_exit(pids, graceful_wait_sec) if pids else []
    forced: list[int] = []
    failed: list[int] = []
    if still and force:
        forced = list(still)
        failed = force_stop_pids(still)
        still = wait_for_pids_exit(failed, 2.0) if failed else []
    return {
        "detected_pids": pids,
        "signal_paths": [str(p) for p in signals],
        "forced_pids": forced,
        "remaining_pids": still,
        "ok": not still,
    }


def snapshot_status_store(store: Any) -> dict[str, Any]:
    """Convert a StatusStore snapshot into a JSON-friendly dict."""
    try:
        snap = store.snapshot()
    except Exception:  # noqa: BLE001
        return {}
    events = []
    for event in getattr(snap, "recent_events", ())[:20]:
        events.append(
            {
                "timestamp": getattr(event, "timestamp", 0),
                "kind": getattr(event, "kind", ""),
                "detail": getattr(event, "detail", ""),
            }
        )
    return {
        "running": getattr(snap, "running", False),
        "last_eval_at": getattr(snap, "last_eval_at", None),
        "total_classified": getattr(snap, "total_classified", 0),
        "blocked": getattr(snap, "blocked", 0),
        "slipped": getattr(snap, "slipped", 0),
        "false_positives": getattr(snap, "false_positives", 0),
        "detection_rate": getattr(snap, "detection_rate", 0.0),
        "false_positive_rate": getattr(snap, "false_positive_rate", 0.0),
        "recent_events": events,
        "by_pattern": dict(getattr(snap, "by_pattern", {}) or {}),
    }


def prepare_for_update_install(
    *,
    status_store: Any | None = None,
    shutdown_hook: Callable[[], None] | None = None,
    exclude_self: bool = True,
    graceful_wait_sec: float = DEFAULT_GRACEFUL_WAIT_SEC,
    reason: str = "pre-update",
) -> dict[str, Any]:
    """
    Full pre-install sequence: save state, stop others, run local shutdown hook.

    Shared entry point for AppUpdateScheduler confirm-before-install path.
    """
    status_payload = snapshot_status_store(status_store) if status_store else {}
    state_path = save_pre_update_state(status_snapshot=status_payload)
    exclude = os.getpid() if exclude_self else None
    stop_result = stop_running_instances(
        exclude_pid=exclude,
        graceful_wait_sec=graceful_wait_sec,
        force=True,
        reason=reason,
    )
    if shutdown_hook is not None:
        try:
            shutdown_hook()
        except Exception as exc:  # noqa: BLE001
            stop_result["shutdown_hook_error"] = str(exc)
    stop_result["pre_update_state"] = str(state_path)
    return stop_result


class ShutdownSignalWatch:
    """Background poller: when an *external* shutdown signal appears, invoke hook."""

    def __init__(
        self,
        on_signal: Callable[[], None],
        poll_sec: float = 1.0,
    ) -> None:
        self.on_signal = on_signal
        self.poll_sec = poll_sec
        self._stop = __import__("threading").Event()
        self._thread: Any = None
        self._fired = False

    def start(self) -> None:
        threading = __import__("threading")
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._fired = False
        self._thread = threading.Thread(
            target=self._loop, name="aah-shutdown-watch", daemon=True
        )
        self._thread.start()

    def stop(self, join_timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=join_timeout)

    def _loop(self) -> None:
        while not self._stop.wait(self.poll_sec):
            if self._fired:
                return
            if is_shutdown_requested(ignore_own_request=True):
                self._fired = True
                try:
                    self.on_signal()
                except Exception:  # noqa: BLE001
                    pass
                return
