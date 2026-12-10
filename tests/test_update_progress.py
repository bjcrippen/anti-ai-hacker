"""Updater progress pop-up gate, callback wiring, and install/relaunch path."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from anti_ai_hacker import __version__
from anti_ai_hacker.ui.app_updater import (
    AppUpdateScheduler,
    ReleaseAsset,
    UpdateCheckResult,
    download_and_verify,
    is_newer,
    parse_version,
)
from anti_ai_hacker.ui.update_progress import (
    ProgressEvent,
    RecordingProgressUI,
    install_update_with_progress,
    should_show_progress_popup,
    stage_update_with_progress,
)


# ---------------------------------------------------------------------------
# New-version detection gate (progress pop-up must NOT open when current)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("remote", "local", "expect_newer"),
    [
        ("v0.2.0", "0.1.15", True),
        ("v0.1.16-demo-windows", "0.1.15", True),
        ("v0.1.15", "0.1.15", False),
        ("v0.1.14", "0.1.15", False),
        ("0.1.15", __version__, False),
        ("v9.9.9", __version__, True),
    ],
)
def test_is_newer_distinguishes_available_vs_current(
    remote: str, local: str, expect_newer: bool
) -> None:
    """Concrete version pairs for the pop-up gate's underlying compare."""
    assert is_newer(remote, local) is expect_newer
    # parse_version feeds is_newer — keep the tuple compare honest.
    assert (parse_version(remote) > parse_version(local)) is expect_newer


@pytest.mark.parametrize(
    ("newer", "asset_present", "expect_popup"),
    [
        (True, True, True),
        (True, False, False),
        (False, True, False),
        (False, False, False),
    ],
)
def test_should_show_progress_popup_gate(
    newer: bool, asset_present: bool, expect_popup: bool
) -> None:
    assert (
        should_show_progress_popup(newer=newer, asset_present=asset_present)
        is expect_popup
    )


def test_up_to_date_check_does_not_open_progress_popup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Already-current result must never stage or open the progress UI."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    current = UpdateCheckResult(
        ok=True,
        newer=False,
        message=f"Up to date (local v{__version__}, remote v{__version__}).",
        asset=ReleaseAsset(
            tag=f"v{__version__}",
            name="AntiAIHacker-Demo.exe",
            url="https://example.invalid/AntiAIHacker-Demo.exe",
            size=100,
            digest=None,
        ),
    )
    ui = RecordingProgressUI()
    stage_calls: list[object] = []

    sched = AppUpdateScheduler(
        on_message=lambda *_: None,
        on_update_available=lambda *_: stage_calls.append("prompt"),
        on_check_result=lambda *_: None,
        flavor="demo",
        progress_ui_factory=lambda: ui,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.check_for_update",
        lambda flavor=None: current,
    )
    real_stage = MagicMock(side_effect=AssertionError("must not stage when current"))
    monkeypatch.setattr("anti_ai_hacker.ui.app_updater.stage_update", real_stage)
    monkeypatch.setattr(
        "anti_ai_hacker.ui.update_progress.stage_update_with_progress",
        MagicMock(side_effect=AssertionError("must not open progress when current")),
    )

    out = sched.check_now(force_prompt=True)
    assert out.newer is False
    assert ui.opened == []
    assert ui.events == []
    assert stage_calls == []
    real_stage.assert_not_called()


def test_newer_check_opens_progress_popup_before_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Newer remote is the trigger: progress UI opens, then update-available prompt."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    asset = ReleaseAsset(
        tag="v9.9.9",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/AntiAIHacker-Demo.exe",
        size=2048,
        digest=None,
    )
    newer = UpdateCheckResult(
        ok=True, message="Update available", newer=True, asset=asset
    )
    staged_path = tmp_path / "AntiAIHacker" / "updates" / "AntiAIHacker-Demo.exe"
    staged_path.parent.mkdir(parents=True, exist_ok=True)
    staged_path.write_bytes(b"MZ")
    prompts: list[Path] = []
    ui = RecordingProgressUI()

    def fake_stage(a, *, on_progress=None):
        if on_progress is not None:
            on_progress(
                ProgressEvent(
                    phase="download",
                    message="Downloading…",
                    bytes_done=1024,
                    bytes_total=2048,
                )
            )
            on_progress(
                ProgressEvent(
                    phase="download",
                    message="Downloading…",
                    bytes_done=2048,
                    bytes_total=2048,
                )
            )
        return staged_path

    sched = AppUpdateScheduler(
        on_message=lambda *_: None,
        on_update_available=lambda _r, staged: prompts.append(staged),
        on_check_result=lambda *_: None,
        flavor="demo",
        progress_ui_factory=lambda: ui,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.check_for_update",
        lambda flavor=None: newer,
    )
    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.stage_update",
        fake_stage,
    )

    out = sched.check_now(force_prompt=True)
    assert out.newer is True
    assert is_newer(asset.tag, __version__) is True
    assert should_show_progress_popup(newer=True, asset_present=True) is True
    assert ui.opened, "progress pop-up must open when a newer version is available"
    assert ui.closed >= 1
    assert any(e.phase == "download" for e in ui.events)
    assert prompts == [staged_path]


# ---------------------------------------------------------------------------
# Progress callback / pop-up helpers (no display required)
# ---------------------------------------------------------------------------


def test_progress_event_determinate_vs_indeterminate() -> None:
    known = ProgressEvent(
        phase="download", message="x", bytes_done=50, bytes_total=100
    )
    unknown = ProgressEvent(phase="verify", message="y")
    assert known.determinate is True
    assert known.fraction == 0.5
    assert unknown.determinate is False
    assert unknown.fraction == 0.0


def test_download_and_verify_emits_progress_callbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"MZ" + (b"\0" * 1000)
    asset = ReleaseAsset(
        tag="v1.2.3",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/AntiAIHacker-Demo.exe",
        size=len(payload),
        digest=None,
    )
    events: list[ProgressEvent] = []

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n: int = -1):
            if not hasattr(self, "_data"):
                self._data = payload
            if not self._data:
                return b""
            chunk, self._data = self._data[:n], self._data[n:]
            return chunk

    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.urllib.request.urlopen",
        lambda *_a, **_k: FakeResp(),
    )
    dest = tmp_path / "out.exe"
    out = download_and_verify(asset, dest, on_progress=events.append)
    assert out == dest
    assert dest.read_bytes() == payload
    assert events, "expected progress callbacks during download"
    assert events[0].phase == "download"
    assert any(e.phase == "verify" for e in events)
    # Known size → determinate ticks with matching totals.
    download_ticks = [e for e in events if e.phase == "download" and e.bytes_total]
    assert download_ticks
    assert download_ticks[-1].bytes_done == len(payload)
    assert download_ticks[-1].bytes_total == len(payload)


def test_stage_update_with_progress_closes_ui(tmp_path: Path) -> None:
    asset = ReleaseAsset(
        tag="v9.9.9",
        name="AntiAIHacker-Personal.exe",
        url="https://example.invalid/x",
        size=10,
        digest=None,
    )
    staged = tmp_path / "staged.exe"
    ui = RecordingProgressUI()

    def stage_fn(a, *, on_progress=None):
        if on_progress:
            on_progress(
                ProgressEvent(
                    phase="download",
                    message="chunk",
                    bytes_done=10,
                    bytes_total=10,
                )
            )
        staged.write_bytes(b"MZ")
        return staged

    out = stage_update_with_progress(asset, ui=ui, stage_fn=stage_fn)
    assert out == staged
    assert ui.opened
    assert ui.closed == 1
    assert ui.is_open is False


def test_install_update_with_progress_calls_apply_and_relaunch(
    tmp_path: Path,
) -> None:
    """Pop-up install path must invoke apply (shutdown + relaunch), not skip it."""
    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(b"MZ")
    ui = RecordingProgressUI()
    apply_calls: list[dict] = []
    hook_calls: list[str] = []

    def apply_fn(path, *, shutdown_hook=None, status_store=None, prepare=True):
        apply_calls.append(
            {
                "path": path,
                "shutdown_hook": shutdown_hook,
                "status_store": status_store,
                "prepare": prepare,
            }
        )
        if shutdown_hook is not None:
            shutdown_hook()
        return {"ok": True}

    def hook() -> None:
        hook_calls.append("shutdown")

    result = install_update_with_progress(
        staged,
        ui=ui,
        shutdown_hook=hook,
        status_store={"store": True},
        apply_fn=apply_fn,
    )
    assert result == {"ok": True}
    assert len(apply_calls) == 1
    assert apply_calls[0]["path"] == staged
    assert apply_calls[0]["shutdown_hook"] is hook
    assert hook_calls == ["shutdown"]
    assert ui.opened
    assert any(e.phase == "install" for e in ui.events)
    assert any(e.phase == "restart" for e in ui.events)
    # "Installing…" must not precede apply — only prepare, then post-arm relaunch.
    assert ui.events[0].phase == "install"
    assert "Preparing" in ui.events[0].message
    assert ui.events[-1].phase == "restart"
    assert "Apply helper armed" in ui.events[-1].message
    assert not any("Installing and launching" in e.message for e in ui.events)
    assert ui.closed == 1


def test_tray_wires_install_through_progress_popup() -> None:
    tray_path = (
        Path(__file__).resolve().parents[1]
        / "anti_ai_hacker"
        / "ui"
        / "tray_app.py"
    )
    source = tray_path.read_text(encoding="utf-8")
    assert "install_update_with_progress" in source
    assert "apply_update_and_restart(" not in source
    assert "shutdown_hook=self._prepare_install_shutdown" in source
    assert "run_access_prompt" in source
    assert "_start_access_prompts" in source


def test_download_rejects_digest_mismatch_and_clears_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"MZ" + (b"\0" * 64)
    asset = ReleaseAsset(
        tag="v9.9.9",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/AntiAIHacker-Demo.exe",
        size=len(payload),
        digest="sha256:" + ("0" * 64),
    )

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n: int = -1):
            if not hasattr(self, "_data"):
                self._data = payload
            if not self._data:
                return b""
            chunk, self._data = self._data[:n], self._data[n:]
            return chunk

    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.urllib.request.urlopen",
        lambda *_a, **_k: FakeResp(),
    )
    dest = tmp_path / "AntiAIHacker-Demo.exe"
    with pytest.raises(ValueError, match="sha256"):
        download_and_verify(asset, dest)
    assert not dest.exists()
    assert not dest.with_suffix(dest.suffix + ".partial").exists()


def test_download_rejects_non_pe_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"NOT_A_PE_FILE_CONTENT_XXXX"
    asset = ReleaseAsset(
        tag="v9.9.9",
        name="AntiAIHacker-Demo.exe",
        url="https://example.invalid/x",
        size=len(payload),
        digest=None,
    )

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n: int = -1):
            if not hasattr(self, "_data"):
                self._data = payload
            if not self._data:
                return b""
            chunk, self._data = self._data[:n], self._data[n:]
            return chunk

    monkeypatch.setattr(
        "anti_ai_hacker.ui.app_updater.urllib.request.urlopen",
        lambda *_a, **_k: FakeResp(),
    )
    dest = tmp_path / "out.exe"
    with pytest.raises(ValueError, match="PE"):
        download_and_verify(asset, dest)
    assert not dest.exists()


def test_verify_staged_update_rejects_partial_and_corrupt(tmp_path: Path) -> None:
    from anti_ai_hacker.ui.app_updater import verify_staged_update

    missing = tmp_path / "missing.exe"
    with pytest.raises(ValueError, match="missing"):
        verify_staged_update(missing)

    partial = tmp_path / "AntiAIHacker-Demo.exe.partial"
    partial.write_bytes(b"MZ" + b"\0" * 10)
    with pytest.raises(ValueError, match="partial"):
        verify_staged_update(partial)

    tiny = tmp_path / "tiny.exe"
    tiny.write_bytes(b"M")
    with pytest.raises(ValueError, match="too small"):
        verify_staged_update(tiny)

    corrupt = tmp_path / "corrupt.exe"
    corrupt.write_bytes(b"XX" + b"\0" * 20)
    with pytest.raises(ValueError, match="PE"):
        verify_staged_update(corrupt)

    good = tmp_path / "good.exe"
    good.write_bytes(b"MZ" + b"\0" * 20)
    verify_staged_update(good)  # must not raise


def test_apply_update_refuses_corrupt_before_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from anti_ai_hacker.ui import app_updater as au

    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(b"not-pe-content-here")
    monkeypatch.setattr(au, "current_exe_path", lambda: tmp_path / "running.exe")
    with pytest.raises(ValueError, match="PE"):
        au.apply_update_and_restart(staged, prepare=False)


def test_apply_update_arms_helper_before_shutdown_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Copy helper must be Popened before tray shutdown_hook (icon.stop/exit)."""
    from anti_ai_hacker.ui import app_updater as au

    staged = tmp_path / "AntiAIHacker-Demo.exe"
    staged.write_bytes(b"MZ" + b"\0" * 20)
    target = tmp_path / "running.exe"
    order: list[str] = []
    prepare_kwargs: dict[str, object] = {}

    monkeypatch.setattr(au, "current_exe_path", lambda: target)
    monkeypatch.setattr(au, "app_data_dir", lambda: tmp_path)

    def fake_prepare(**kwargs):
        prepare_kwargs.update(kwargs)
        order.append("prepare")
        return {"ok": True}

    def fake_popen(*_args, **_kwargs):
        bat = tmp_path / "updates" / "_apply_update.cmd"
        assert bat.is_file(), "helper script must exist before Popen"
        order.append("popen")
        return MagicMock()

    monkeypatch.setattr(au, "prepare_for_update_install", fake_prepare)
    monkeypatch.setattr(au.subprocess, "Popen", fake_popen)

    def hook() -> None:
        order.append("shutdown_hook")

    result = au.apply_update_and_restart(
        staged, shutdown_hook=hook, prepare=True
    )
    assert result == {"ok": True}
    assert prepare_kwargs.get("shutdown_hook") is None
    assert order == ["prepare", "popen", "shutdown_hook"]

    # prepare=False still arms helper before self-exit.
    order.clear()
    au.apply_update_and_restart(staged, shutdown_hook=hook, prepare=False)
    assert order == ["popen", "shutdown_hook"]

    bat_text = (tmp_path / "updates" / "_apply_update.cmd").read_text(encoding="utf-8")
    assert "COPY_FAILED" in bat_text
    assert "errorlevel" in bat_text.lower()
    assert "_apply_update.log" in bat_text
    assert "COPY_OK" in bat_text
