"""First-boot Windows Defender self-exclusion."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.ui import defender_exclusion as de


def test_non_windows_is_noop(monkeypatch) -> None:
    monkeypatch.setattr(de, "is_windows", lambda: False)
    result = de.ensure_defender_exclusion(notify=False)
    assert result.status == "noop_non_windows"
    assert result.show_user_message is False


def test_dev_non_frozen_is_noop_without_flag(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: tmp_path)
    monkeypatch.setattr(de, "resolve_install_targets", lambda: None)
    result = de.ensure_defender_exclusion(notify=False)
    assert result.status == "noop_dev"
    assert not (tmp_path / de.FLAG_FILENAME).exists()


def test_persisted_flag_short_circuits(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: tmp_path)
    path = de.save_exclusion_flag(
        "applied",
        message="already done",
        install_dir=str(tmp_path / "install"),
        exe_name="AntiAIHacker-Demo.exe",
    )
    called = {"query": False}

    def boom() -> tuple[list[str], list[str]]:
        called["query"] = True
        raise AssertionError("should not query when flag exists")

    monkeypatch.setattr(de, "query_exclusions", boom)
    result = de.ensure_defender_exclusion(notify=False)
    assert result.status == "applied"
    assert result.message == "already done"
    assert result.path == path
    assert called["query"] is False


def test_already_excluded_records_flag(tmp_path: Path, monkeypatch) -> None:
    install = tmp_path / "Programs" / "AntiAIHackerDemo"
    install.mkdir(parents=True)
    exe = install / "AntiAIHacker-Demo.exe"
    exe.write_bytes(b"mz")

    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: tmp_path / "appdata")
    monkeypatch.setattr(de, "resolve_install_targets", lambda: (install, exe))
    monkeypatch.setattr(
        de,
        "query_exclusions",
        lambda: ([str(install)], ["AntiAIHacker-Demo.exe"]),
    )
    apply_calls: list[tuple[Path, str]] = []
    monkeypatch.setattr(
        de,
        "apply_exclusions",
        lambda d, n: apply_calls.append((d, n)),
    )
    monkeypatch.setattr(de, "is_elevated", lambda: True)

    result = de.ensure_defender_exclusion(notify=False)
    assert result.status == "already_excluded"
    assert apply_calls == []
    flag = de.load_exclusion_flag()
    assert flag is not None
    assert flag["status"] == "already_excluded"


def test_elevated_apply_persists(tmp_path: Path, monkeypatch) -> None:
    install = tmp_path / "Programs" / "AntiAIHacker"
    install.mkdir(parents=True)
    exe = install / "AntiAIHacker.exe"
    exe.write_bytes(b"mz")

    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: tmp_path / "appdata")
    monkeypatch.setattr(de, "resolve_install_targets", lambda: (install, exe))
    monkeypatch.setattr(de, "query_exclusions", lambda: ([], []))
    monkeypatch.setattr(de, "is_elevated", lambda: True)
    applied: list[tuple[str, str]] = []

    def fake_apply(directory: Path, name: str) -> None:
        applied.append((str(directory), name))

    monkeypatch.setattr(de, "apply_exclusions", fake_apply)

    result = de.ensure_defender_exclusion(notify=False)
    assert result.status == "applied"
    assert applied == [(str(install), "AntiAIHacker.exe")]
    assert de.load_exclusion_flag()["status"] == "applied"


def test_uac_cancel_skips_with_message(tmp_path: Path, monkeypatch) -> None:
    install = tmp_path / "Programs" / "AntiAIHackerDemo"
    install.mkdir(parents=True)
    exe = install / "AntiAIHacker-Demo.exe"
    exe.write_bytes(b"mz")

    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: tmp_path / "appdata")
    monkeypatch.setattr(de, "resolve_install_targets", lambda: (install, exe))
    monkeypatch.setattr(de, "query_exclusions", lambda: ([], []))
    monkeypatch.setattr(de, "is_elevated", lambda: False)
    monkeypatch.setattr(de, "apply_exclusions_elevated", lambda *_a, **_k: False)
    notices: list[str] = []
    monkeypatch.setattr(de, "_notify_skip", lambda msg: notices.append(msg))

    result = de.ensure_defender_exclusion(notify=True)
    assert result.status == "skipped"
    assert result.show_user_message is True
    assert notices and "not applied" in notices[0].lower()
    assert de.load_exclusion_flag()["status"] == "skipped"

    # Second start: flag short-circuit, no new notify.
    notices.clear()
    again = de.ensure_defender_exclusion(notify=True)
    assert again.status == "skipped"
    assert notices == []


def test_elevate_helper_success(tmp_path: Path, monkeypatch) -> None:
    install = tmp_path / "Programs" / "AntiAIHackerPersonal"
    install.mkdir(parents=True)
    exe = install / "AntiAIHacker-Personal.exe"
    exe.write_bytes(b"mz")

    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: tmp_path / "appdata")
    monkeypatch.setattr(de, "resolve_install_targets", lambda: (install, exe))
    monkeypatch.setattr(de, "query_exclusions", lambda: ([], []))
    monkeypatch.setattr(de, "is_elevated", lambda: False)
    monkeypatch.setattr(de, "apply_exclusions_elevated", lambda *_a, **_k: True)

    result = de.ensure_defender_exclusion(notify=False)
    assert result.status == "applied"
    assert "elevated" in result.message.lower()


def test_resolve_install_targets_frozen(monkeypatch, tmp_path: Path) -> None:
    exe = tmp_path / "AntiAIHacker-Demo.exe"
    exe.write_bytes(b"mz")
    monkeypatch.setattr(de.sys, "frozen", True, raising=False)
    monkeypatch.setattr(de.sys, "executable", str(exe))
    targets = de.resolve_install_targets()
    assert targets is not None
    assert targets[0] == tmp_path.resolve()
    assert targets[1] == exe.resolve()


def test_resolve_install_targets_rejects_unrelated_exe(
    monkeypatch, tmp_path: Path
) -> None:
    exe = tmp_path / "notepad.exe"
    exe.write_bytes(b"mz")
    monkeypatch.setattr(de.sys, "frozen", True, raising=False)
    monkeypatch.setattr(de.sys, "executable", str(exe))
    assert de.resolve_install_targets() is None


def test_resolve_install_targets_non_frozen(monkeypatch) -> None:
    monkeypatch.setattr(de.sys, "frozen", False, raising=False)
    assert de.resolve_install_targets() is None


def test_ps_single_quote_escapes() -> None:
    assert de._ps_single_quote(r"C:\O'Brien\App") == r"'C:\O''Brien\App'"


def test_corrupt_flag_recovers_and_reapplies(tmp_path: Path, monkeypatch) -> None:
    """Hostile flag mutator: invalid JSON / schema → re-run first-boot path."""
    install = tmp_path / "Programs" / "AntiAIHackerDemo"
    install.mkdir(parents=True)
    exe = install / "AntiAIHacker-Demo.exe"
    exe.write_bytes(b"mz")
    appdata = tmp_path / "appdata"
    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: appdata)
    monkeypatch.setattr(de, "resolve_install_targets", lambda: (install, exe))
    monkeypatch.setattr(de, "query_exclusions", lambda: ([], []))
    monkeypatch.setattr(de, "is_elevated", lambda: True)
    monkeypatch.setattr(de, "apply_exclusions", lambda *_a, **_k: None)

    flag = appdata / de.FLAG_FILENAME
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.write_text("{broken", encoding="utf-8")
    assert de.load_exclusion_flag() is None
    result = de.ensure_defender_exclusion(notify=False)
    assert result.status == "applied"
    assert de.load_exclusion_flag()["status"] == "applied"


def test_invalid_status_and_wrong_shape_flag_ignored(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(de, "app_data_dir", lambda: tmp_path)
    flag = tmp_path / de.FLAG_FILENAME
    flag.write_text(
        json.dumps({"schema_version": 1, "status": "totally-bogus"}),
        encoding="utf-8",
    )
    assert de.load_exclusion_flag() is None
    flag.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
    assert de.load_exclusion_flag() is None


def test_failed_status_short_circuits_no_uac_loop(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: tmp_path)
    de.save_exclusion_flag(
        "failed",
        message="prior failure",
        install_dir=str(tmp_path / "install"),
        exe_name="AntiAIHacker-Demo.exe",
    )
    elevate_calls: list[int] = []
    monkeypatch.setattr(
        de,
        "apply_exclusions_elevated",
        lambda *_a, **_k: elevate_calls.append(1) or False,
    )
    monkeypatch.setattr(
        de,
        "resolve_install_targets",
        lambda: (_ for _ in ()).throw(AssertionError("should short-circuit")),
    )
    result = de.ensure_defender_exclusion(notify=True)
    assert result.status == "failed"
    assert elevate_calls == []


def test_flag_deleted_mid_run_allows_retry(tmp_path: Path, monkeypatch) -> None:
    install = tmp_path / "Programs" / "AntiAIHacker"
    install.mkdir(parents=True)
    exe = install / "AntiAIHacker.exe"
    exe.write_bytes(b"mz")
    appdata = tmp_path / "appdata"
    monkeypatch.setattr(de, "is_windows", lambda: True)
    monkeypatch.setattr(de, "app_data_dir", lambda: appdata)
    monkeypatch.setattr(de, "resolve_install_targets", lambda: (install, exe))
    monkeypatch.setattr(de, "query_exclusions", lambda: ([], []))
    monkeypatch.setattr(de, "is_elevated", lambda: False)
    monkeypatch.setattr(de, "apply_exclusions_elevated", lambda *_a, **_k: False)
    monkeypatch.setattr(de, "_notify_skip", lambda _msg: None)

    first = de.ensure_defender_exclusion(notify=False)
    assert first.status == "skipped"
    (appdata / de.FLAG_FILENAME).unlink()
    assert de.load_exclusion_flag() is None
    monkeypatch.setattr(de, "apply_exclusions_elevated", lambda *_a, **_k: True)
    second = de.ensure_defender_exclusion(notify=False)
    assert second.status == "applied"
