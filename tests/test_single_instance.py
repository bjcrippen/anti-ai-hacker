"""Global single-instance lock: same-version block + newer evicts older."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from anti_ai_hacker.ui import single_instance as si
from anti_ai_hacker.ui.update_shutdown import is_shutdown_requested


@pytest.fixture(autouse=True)
def _isolate_lock(tmp_path: Path, monkeypatch):
    """Each test gets a fresh state dir and no leftover process hold."""
    monkeypatch.setenv("ANTI_AI_HACKER_SINGLE_INSTANCE_DIR", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "roaming-local"))
    si.release_single_instance()
    yield
    si.release_single_instance()


def test_compare_versions_uses_packaging_numbers() -> None:
    assert si.compare_versions("0.1.22", "0.1.21") == 1
    assert si.compare_versions("v0.1.21", "0.1.21") == 0
    assert si.compare_versions("0.1.20-demo-windows", "0.1.21") == -1


def test_first_acquire_writes_pid_and_version(tmp_path: Path) -> None:
    result = si.ensure_single_instance(version="0.1.22", base_dir=tmp_path)
    assert result.ok
    assert result.action == "acquired"
    holder = si.read_holder(si.state_path(tmp_path))
    assert holder is not None
    assert holder.pid == os.getpid()
    assert holder.version == "0.1.22"
    assert si.state_path(tmp_path).is_file()
    raw = json.loads(si.state_path(tmp_path).read_text(encoding="utf-8"))
    assert raw["mutex"] == si.MUTEX_NAME


def test_second_same_version_launch_blocked(tmp_path: Path) -> None:
    """Tray already on 0.1.22 → second 0.1.22 start exits (blocked)."""
    fake_pid = 424242
    si.write_holder(si.HolderState(pid=fake_pid, version="0.1.22"), si.state_path(tmp_path))

    alive = {fake_pid: True}

    result = si.ensure_single_instance(
        version="0.1.22",
        base_dir=tmp_path,
        pid_alive_fn=lambda pid: alive.get(pid, False),
    )
    assert not result.ok
    assert result.action == "blocked"
    assert result.holder is not None
    assert result.holder.pid == fake_pid
    # State unchanged — older/same holder remains.
    assert si.read_holder(si.state_path(tmp_path)) == si.HolderState(
        pid=fake_pid, version="0.1.22"
    )


def test_older_version_blocked_when_newer_already_running(tmp_path: Path) -> None:
    fake_pid = 515151
    si.write_holder(si.HolderState(pid=fake_pid, version="0.1.22"), si.state_path(tmp_path))
    result = si.ensure_single_instance(
        version="0.1.21",
        base_dir=tmp_path,
        pid_alive_fn=lambda pid: pid == fake_pid,
    )
    assert not result.ok
    assert result.action == "blocked"


def test_newer_version_evicts_older_tray(tmp_path: Path, monkeypatch) -> None:
    """
    Two-version tray scenario: older (0.1.21) is live; newer (0.1.22) starts,
    signals graceful quit, older exits, newer remains as holder.
    """
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    older_pid = 606060
    si.write_holder(
        si.HolderState(pid=older_pid, version="0.1.21"),
        si.state_path(tmp_path),
    )

    alive = {older_pid: True}
    shutdown_calls: list[dict] = []
    forced: list[int] = []

    def fake_shutdown(*, reason: str = "", exclude_pid: int | None = None):
        shutdown_calls.append({"reason": reason, "exclude_pid": exclude_pid})
        # Graceful tray quit: older process exits.
        alive[older_pid] = False
        return [tmp_path / "shutdown_requested.json"]

    def fake_wait(pids, timeout_sec):
        return [pid for pid in pids if alive.get(pid, False)]

    def fake_force(pids):
        forced.extend(pids)
        for pid in pids:
            alive[pid] = False
        return []

    result = si.ensure_single_instance(
        version="0.1.22",
        base_dir=tmp_path,
        graceful_wait_sec=1.0,
        pid_alive_fn=lambda pid: alive.get(pid, pid == os.getpid()),
        request_shutdown_fn=fake_shutdown,
        wait_fn=fake_wait,
        force_fn=fake_force,
    )

    assert result.ok
    assert result.action == "evicted_older"
    assert shutdown_calls and shutdown_calls[0]["reason"] == "newer-instance"
    assert not forced  # graceful exit — no hard terminate
    holder = si.read_holder(si.state_path(tmp_path))
    assert holder is not None
    assert holder.pid == os.getpid()
    assert holder.version == "0.1.22"
    assert result.previous == si.HolderState(pid=older_pid, version="0.1.21")


def test_newer_force_stops_when_graceful_ignored(tmp_path: Path) -> None:
    older_pid = 707070
    si.write_holder(
        si.HolderState(pid=older_pid, version="0.1.20"),
        si.state_path(tmp_path),
    )
    alive = {older_pid: True}
    forced: list[int] = []

    def fake_shutdown(**_kwargs):
        return []

    def fake_wait(pids, timeout_sec):
        return [pid for pid in pids if alive.get(pid, False)]

    def fake_force(pids):
        forced.extend(pids)
        for pid in pids:
            alive[pid] = False
        return []

    result = si.ensure_single_instance(
        version="0.1.22",
        base_dir=tmp_path,
        graceful_wait_sec=0.1,
        pid_alive_fn=lambda pid: alive.get(pid, False),
        request_shutdown_fn=fake_shutdown,
        wait_fn=fake_wait,
        force_fn=fake_force,
    )
    assert result.ok
    assert forced == [older_pid]
    assert si.read_holder(si.state_path(tmp_path)).version == "0.1.22"


def test_stale_holder_reclaimed(tmp_path: Path) -> None:
    dead_pid = 808080
    si.write_holder(
        si.HolderState(pid=dead_pid, version="0.1.22"),
        si.state_path(tmp_path),
    )
    result = si.ensure_single_instance(
        version="0.1.21",
        base_dir=tmp_path,
        pid_alive_fn=lambda pid: False,
    )
    assert result.ok
    assert result.action == "acquired"
    assert si.read_holder(si.state_path(tmp_path)).pid == os.getpid()


def test_release_clears_state(tmp_path: Path) -> None:
    assert si.ensure_single_instance(version="0.1.22", base_dir=tmp_path).ok
    assert si.state_path(tmp_path).is_file()
    si.release_single_instance()
    assert not si.state_path(tmp_path).is_file()


def test_win_app_exits_quietly_when_blocked(tmp_path: Path, monkeypatch, capsys) -> None:
    from anti_ai_hacker import win_app

    fake_pid = 909090
    monkeypatch.setenv("ANTI_AI_HACKER_SINGLE_INSTANCE_DIR", str(tmp_path))
    si.write_holder(si.HolderState(pid=fake_pid, version="9.9.9"), si.state_path(tmp_path))
    monkeypatch.setattr(si, "pid_alive", lambda pid: pid == fake_pid)

    code = win_app.main([])
    assert code == 0
    err = capsys.readouterr().err
    assert "already running" in err.lower()


def test_real_shutdown_signal_written_on_evict(tmp_path: Path, monkeypatch) -> None:
    """Integration with update_shutdown signal file (tray watches this)."""
    local = tmp_path / "Local"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    older_pid = 111222
    base = tmp_path / "inst"
    si.write_holder(si.HolderState(pid=older_pid, version="0.1.10"), si.state_path(base))

    alive = {older_pid: True}

    def wait_then_die(pids, timeout_sec):
        # Older tray's watch ignores only *its* own request_by_pid; from the
        # older process the newer starter's signal is external → quit.
        # Here we assert the signal exists (ignore_own=False) then mark dead.
        if is_shutdown_requested(ignore_own_request=False):
            alive[older_pid] = False
        return [pid for pid in pids if alive.get(pid, False)]

    result = si.ensure_single_instance(
        version="0.1.22",
        base_dir=base,
        graceful_wait_sec=2.0,
        force=False,
        pid_alive_fn=lambda pid: alive.get(pid, False),
        wait_fn=wait_then_die,
    )
    assert result.ok
    assert result.action == "evicted_older"


def test_corrupt_single_instance_json_reclaimed(tmp_path: Path) -> None:
    """Hostile/corrupt lock state must not brick newest-wins acquire."""
    path = si.state_path(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not-json@@@", encoding="utf-8")
    assert si.read_holder(path) is None
    result = si.ensure_single_instance(version="0.1.23", base_dir=tmp_path)
    assert result.ok
    assert result.action == "acquired"
    holder = si.read_holder(path)
    assert holder is not None
    assert holder.version == "0.1.23"


def test_truncated_and_empty_holder_fields_ignored(tmp_path: Path) -> None:
    path = si.state_path(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"pid": 0, "version": ""}\n', encoding="utf-8")
    assert si.read_holder(path) is None
    path.write_text('{"pid": "nope", "version": "0.1.1"}\n', encoding="utf-8")
    assert si.read_holder(path) is None


def test_version_thrash_newest_wins_stress(tmp_path: Path) -> None:
    """Alternate older/newer acquire outcomes under rapid succession."""
    alive: dict[int, bool] = {}
    current_holder = {"pid": 0, "version": ""}

    def shutdown(**_kwargs):
        pid = current_holder["pid"]
        if pid:
            alive[pid] = False
        return []

    def wait(pids, _timeout):
        return [p for p in pids if alive.get(p, False)]

    def force(pids):
        for p in pids:
            alive[p] = False
        return []

    # Seed older live holder.
    older = 900001
    alive[older] = True
    current_holder.update(pid=older, version="0.1.20")
    si.write_holder(si.HolderState(pid=older, version="0.1.20"), si.state_path(tmp_path))

    for i, version in enumerate(("0.1.21", "0.1.22", "0.1.23")):
        # Pretend we are a new process each cycle by releasing prior hold.
        si.release_single_instance()
        # Re-seed prior winner as live older tray when testing next bump.
        if i > 0:
            prior_ver = ("0.1.21", "0.1.22", "0.1.23")[i - 1]
            prior_pid = 900001 + i
            alive[prior_pid] = True
            current_holder.update(pid=prior_pid, version=prior_ver)
            si.write_holder(
                si.HolderState(pid=prior_pid, version=prior_ver),
                si.state_path(tmp_path),
            )
        result = si.ensure_single_instance(
            version=version,
            base_dir=tmp_path,
            graceful_wait_sec=0.05,
            pid_alive_fn=lambda pid: alive.get(pid, pid == os.getpid()),
            request_shutdown_fn=shutdown,
            wait_fn=wait,
            force_fn=force,
        )
        assert result.ok, result
        assert result.action == "evicted_older"
        holder = si.read_holder(si.state_path(tmp_path))
        assert holder is not None
        assert holder.version == version
        assert holder.pid == os.getpid()


def test_same_version_rapid_relaunch_stays_blocked(tmp_path: Path) -> None:
    fake = 933333
    si.write_holder(si.HolderState(pid=fake, version="0.1.23"), si.state_path(tmp_path))
    for _ in range(8):
        result = si.ensure_single_instance(
            version="0.1.23",
            base_dir=tmp_path,
            pid_alive_fn=lambda pid: pid == fake,
        )
        assert not result.ok
        assert result.action == "blocked"


def test_same_version_personal_replaces_live_demo(tmp_path: Path) -> None:
    """Expired/demo tray of the same version must not block personal."""
    demo_pid = 955555
    si.write_holder(
        si.HolderState(pid=demo_pid, version="0.1.27", flavor="demo"),
        si.state_path(tmp_path),
    )
    alive = {demo_pid: True}

    def shutdown(**_kwargs):
        alive[demo_pid] = False
        return []

    result = si.ensure_single_instance(
        version="0.1.27",
        flavor="personal",
        base_dir=tmp_path,
        graceful_wait_sec=0.05,
        pid_alive_fn=lambda pid: alive.get(pid, pid == os.getpid()),
        request_shutdown_fn=shutdown,
        wait_fn=lambda pids, _t: [p for p in pids if alive.get(p, False)],
        force_fn=lambda pids: [],
    )
    assert result.ok
    assert result.action == "evicted_demo"
    holder = si.read_holder(si.state_path(tmp_path))
    assert holder is not None
    assert holder.flavor == "personal"
    assert holder.version == "0.1.27"
    assert holder.pid == os.getpid()


def test_same_version_demo_does_not_replace_personal(tmp_path: Path) -> None:
    personal_pid = 966666
    si.write_holder(
        si.HolderState(pid=personal_pid, version="0.1.27", flavor="personal"),
        si.state_path(tmp_path),
    )
    result = si.ensure_single_instance(
        version="0.1.27",
        flavor="demo",
        base_dir=tmp_path,
        pid_alive_fn=lambda pid: pid == personal_pid,
    )
    assert not result.ok
    assert result.action == "blocked"


def test_evict_failed_when_older_survives_force(tmp_path: Path) -> None:
    older = 944444
    si.write_holder(si.HolderState(pid=older, version="0.1.10"), si.state_path(tmp_path))
    alive = {older: True}
    result = si.ensure_single_instance(
        version="0.1.23",
        base_dir=tmp_path,
        graceful_wait_sec=0.01,
        pid_alive_fn=lambda pid: alive.get(pid, False),
        request_shutdown_fn=lambda **_k: [],
        wait_fn=lambda pids, _t: list(pids),
        force_fn=lambda pids: list(pids),  # reports forced but PID still alive
    )
    assert not result.ok
    assert result.action == "evict_failed"
