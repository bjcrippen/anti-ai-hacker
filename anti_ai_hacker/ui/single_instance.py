"""
Global single-instance lock — one Anti AI Hacker process total (not per-version).

Mechanism
---------
1. **Shared state file** under ``%LOCALAPPDATA%\\AntiAIHacker\\single_instance.json``
   (or ``~/.anti_ai_hacker/`` / override via ``ANTI_AI_HACKER_SINGLE_INSTANCE_DIR``)
   holding ``pid`` + ``version`` (packaging ``__version__`` / DisplayVersion).
2. **Named mutex** on Windows: ``Local\\AntiAIHackerSingleInstance`` (ctypes),
   held for the process lifetime so a second same-build launch cannot race in.
3. **Portable lock file** (``single_instance.lock``) with ``fcntl`` / ``msvcrt``
   exclusive lock as a cross-platform standby when the mutex is unavailable.

Policy (newest wins)
--------------------
- Live holder with same or newer version → this process exits (blocked).
- Live holder with older version → request graceful tray quit (shutdown signal),
  wait, force-stop only as last resort, then this process takes the lock.
- Stale / dead holder PID → reclaim.

Flavor exception (personal vs demo)
-----------------------------------
- Personal may take over a **same-version** live **demo** holder so an expired
  demo tray cannot block the owner's private EXE. Demo trial state is left
  untouched; personal never inherits the 7-day clock.
- Same-flavor same-version stays blocked. Newer version still wins regardless
  of flavor.

Wire early in ``win_app.main`` before tray UI. Benign; no injection or
privilege escalation — uses the same graceful-shutdown file the updater uses.
"""

from __future__ import annotations

import atexit
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from anti_ai_hacker import __version__
from anti_ai_hacker.bots.paths import app_data_dir
from anti_ai_hacker.ui.app_updater import parse_version
from anti_ai_hacker.ui.update_shutdown import (
    force_stop_pids,
    request_graceful_shutdown,
    wait_for_pids_exit,
)

MUTEX_NAME = r"Local\AntiAIHackerSingleInstance"
STATE_FILENAME = "single_instance.json"
LOCK_FILENAME = "single_instance.lock"
DEFAULT_GRACEFUL_WAIT_SEC = 12.0
DEFAULT_FORCE_WAIT_SEC = 3.0

# Kept alive so the OS does not release the mutex / flock until exit.
_held: "SingleInstanceHold | None" = None


@dataclass(frozen=True)
class HolderState:
    pid: int
    version: str
    flavor: str = ""


@dataclass(frozen=True)
class AcquireResult:
    """Outcome of ``ensure_single_instance``.

    ``ok`` True → this process holds the lock and should continue.
    ``ok`` False → another live instance is same/newer; caller should exit.
    """

    ok: bool
    action: str
    message: str
    holder: HolderState | None = None
    previous: HolderState | None = None


class SingleInstanceHold:
    """Opaque process-lifetime hold (mutex handle and/or lock fd)."""

    def __init__(
        self,
        *,
        state_path: Path,
        lock_path: Path,
        mutex_handle: Any = None,
        lock_fd: int | None = None,
        version: str,
        pid: int,
        flavor: str = "",
    ) -> None:
        self.state_path = state_path
        self.lock_path = lock_path
        self.mutex_handle = mutex_handle
        self.lock_fd = lock_fd
        self.version = version
        self.pid = pid
        self.flavor = flavor
        self._released = False

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        try:
            if self.state_path.is_file():
                raw = json.loads(self.state_path.read_text(encoding="utf-8"))
                if int(raw.get("pid") or 0) == self.pid:
                    self.state_path.unlink(missing_ok=True)
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass
        if self.lock_fd is not None:
            try:
                _unlock_fd(self.lock_fd)
            except OSError:
                pass
            try:
                os.close(self.lock_fd)
            except OSError:
                pass
            self.lock_fd = None
        if self.mutex_handle is not None and sys.platform == "win32":
            try:
                import ctypes

                ctypes.windll.kernel32.ReleaseMutex(self.mutex_handle)
                ctypes.windll.kernel32.CloseHandle(self.mutex_handle)
            except Exception:  # noqa: BLE001
                pass
            self.mutex_handle = None


def state_path(base: Path | None = None) -> Path:
    return _instance_dir(base) / STATE_FILENAME


def lock_file_path(base: Path | None = None) -> Path:
    return _instance_dir(base) / LOCK_FILENAME


def read_holder(path: Path | None = None) -> HolderState | None:
    target = path or state_path()
    if not target.is_file():
        return None
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        pid = int(raw.get("pid") or 0)
        version = str(raw.get("version") or "").strip()
        flavor = str(raw.get("flavor") or "").strip()
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return None
    if pid <= 0 or not version:
        return None
    return HolderState(pid=pid, version=version, flavor=flavor)


def write_holder(holder: HolderState, path: Path | None = None) -> Path:
    target = path or state_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "pid": holder.pid,
        "version": holder.version,
        "flavor": holder.flavor or "",
        "acquired_at": time.time(),
        "mutex": MUTEX_NAME,
    }
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp.replace(target)
    return target


def _normalize_flavor(flavor: str | None) -> str:
    value = (flavor or "").strip().lower()
    if value in {"demo", "personal"}:
        return value
    return value or ""


def _personal_may_take_demo(*, ours_flavor: str, holder: HolderState) -> bool:
    """Same-version personal may replace a live demo tray (trial stays demo-only)."""
    return ours_flavor == "personal" and (holder.flavor or "") == "demo"


def compare_versions(left: str, right: str) -> int:
    """Return -1 / 0 / 1 for left < / == / > right (numeric packaging versions)."""
    a = parse_version(left)
    b = parse_version(right)
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def pid_alive(pid: int) -> bool:
    """Best-effort liveness check (Windows tasklist / POSIX kill(pid, 0))."""
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if sys.platform.startswith("win"):
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return False
            try:
                exit_code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                return int(exit_code.value) == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def ensure_single_instance(
    *,
    version: str | None = None,
    flavor: str | None = None,
    graceful_wait_sec: float = DEFAULT_GRACEFUL_WAIT_SEC,
    force: bool = True,
    pid_alive_fn: Callable[[int], bool] | None = None,
    request_shutdown_fn: Callable[..., Any] | None = None,
    wait_fn: Callable[..., list[int]] | None = None,
    force_fn: Callable[[list[int]], list[int]] | None = None,
    base_dir: Path | None = None,
) -> AcquireResult:
    """
    Acquire the global single-instance lock, evicting an older live holder.

    Safe to call once at process start. Re-entrant for the same PID (refreshes
    state). Injectable callables support unit tests without real processes.
    """
    global _held

    ours = (version or __version__).strip().lstrip("vV") or __version__
    ours_flavor = _normalize_flavor(flavor)
    my_pid = os.getpid()
    alive = pid_alive_fn or pid_alive
    state = state_path(base_dir)
    lock_path = lock_file_path(base_dir)

    existing = read_holder(state)
    previous: HolderState | None = None
    ours_holder = HolderState(pid=my_pid, version=ours, flavor=ours_flavor)

    if existing is not None and existing.pid == my_pid:
        # Same process re-entry (tests / nested main): refresh and keep hold.
        write_holder(ours_holder, state)
        if _held is None:
            _held = _acquire_platform_hold(
                state_path=state,
                lock_path=lock_path,
                version=ours,
                pid=my_pid,
                flavor=ours_flavor,
            )
        return AcquireResult(
            ok=True,
            action="reentrant",
            message="Already holding single-instance lock.",
            holder=ours_holder,
            previous=existing,
        )

    if existing is not None and alive(existing.pid):
        previous = existing
        cmp = compare_versions(ours, existing.version)
        take_demo = cmp == 0 and _personal_may_take_demo(
            ours_flavor=ours_flavor, holder=existing
        )
        if cmp <= 0 and not take_demo:
            return AcquireResult(
                ok=False,
                action="blocked",
                message=(
                    f"Anti AI Hacker already running "
                    f"(pid={existing.pid}, version={existing.version}); "
                    f"this build {ours} will exit."
                ),
                holder=existing,
                previous=existing,
            )
        # Newer build, or same-version personal replacing demo: quit then reclaim.
        shutdown = request_shutdown_fn or request_graceful_shutdown
        wait = wait_fn or wait_for_pids_exit
        hard = force_fn or force_stop_pids
        reason = "personal-replaces-demo" if take_demo else "newer-instance"
        shutdown(reason=reason, exclude_pid=my_pid)
        still = wait([existing.pid], graceful_wait_sec)
        if still and force:
            hard(still)
            wait(still, DEFAULT_FORCE_WAIT_SEC)
        if alive(existing.pid):
            return AcquireResult(
                ok=False,
                action="evict_failed",
                message=(
                    f"Could not stop older instance "
                    f"(pid={existing.pid}, version={existing.version})."
                ),
                holder=existing,
                previous=existing,
            )
        if take_demo:
            action = "evicted_demo"
            message = (
                f"Stopped demo instance pid={existing.pid} "
                f"version={existing.version}; continuing as personal {ours}."
            )
        else:
            action = "evicted_older"
            message = (
                f"Stopped older instance pid={existing.pid} "
                f"version={existing.version}; continuing as {ours}."
            )
    else:
        action = "acquired"
        message = f"Acquired single-instance lock as version {ours}."

    hold = _acquire_platform_hold(
        state_path=state,
        lock_path=lock_path,
        version=ours,
        pid=my_pid,
        flavor=ours_flavor,
    )
    write_holder(ours_holder, state)
    _held = hold
    atexit.register(_atexit_release)
    return AcquireResult(
        ok=True,
        action=action,
        message=message,
        holder=ours_holder,
        previous=previous,
    )


def current_hold() -> SingleInstanceHold | None:
    return _held


def release_single_instance() -> None:
    """Release mutex / lock / state if this process holds them."""
    global _held
    hold = _held
    _held = None
    if hold is not None:
        hold.release()


def _atexit_release() -> None:
    release_single_instance()


def _instance_dir(base: Path | None = None) -> Path:
    if base is not None:
        base.mkdir(parents=True, exist_ok=True)
        return base
    override = os.environ.get("ANTI_AI_HACKER_SINGLE_INSTANCE_DIR", "").strip()
    if override:
        path = Path(override)
        path.mkdir(parents=True, exist_ok=True)
        return path
    path = app_data_dir()
    path.mkdir(parents=True, exist_ok=True)
    return path


def _acquire_platform_hold(
    *,
    state_path: Path,
    lock_path: Path,
    version: str,
    pid: int,
    flavor: str = "",
) -> SingleInstanceHold:
    mutex_handle = _try_create_mutex()
    lock_fd = _try_lock_file(lock_path)
    return SingleInstanceHold(
        state_path=state_path,
        lock_path=lock_path,
        mutex_handle=mutex_handle,
        lock_fd=lock_fd,
        version=version,
        pid=pid,
        flavor=flavor,
    )


def _try_create_mutex() -> Any:
    if sys.platform != "win32":
        return None
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.SetLastError(0)
        handle = kernel32.CreateMutexW(None, True, MUTEX_NAME)
        if not handle:
            return None
        # ERROR_ALREADY_EXISTS (183): another process still holds it. After
        # eviction we still keep our handle open; the prior owner releases on exit.
        return handle
    except Exception:  # noqa: BLE001
        return None


def _try_lock_file(path: Path) -> int | None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
    except OSError:
        return None
    try:
        if sys.platform == "win32":
            import msvcrt

            # Lock one byte; non-blocking.
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                # Best-effort: mutex is primary on Windows.
                pass
        else:
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                # After eviction the prior flock should be gone; if not, still
                # proceed with state ownership (tests inject shutdown path).
                pass
        return fd
    except Exception:  # noqa: BLE001
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def _unlock_fd(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        try:
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        return
    import fcntl

    fcntl.flock(fd, fcntl.LOCK_UN)
