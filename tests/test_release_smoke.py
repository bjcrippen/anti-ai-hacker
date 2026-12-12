"""Release smoke contracts: version pins, tray, update dialogs, containment chooser."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from anti_ai_hacker import __version__
from anti_ai_hacker.ui.app_updater import (
    CHECK_RESULT_TITLE_FAIL,
    CHECK_RESULT_TITLE_OK,
    prompt_install_restart,
    prompt_rebuild_now,
    prompt_update_check_result,
    user_may_apply_remote,
)
from anti_ai_hacker.ui.build_version import display_version
from anti_ai_hacker.ui.containment import (
    Action,
    ContainmentCandidate,
    PermissionRequired,
)
from anti_ai_hacker.ui.containment_prompt import (
    OfferDecision,
    apply_offer_decision,
    describe_delete_confirm,
    describe_quarantine_confirm,
)
from tools import release_smoke

REPO_ROOT = Path(__file__).resolve().parents[1]
TRAY_PATH = REPO_ROOT / "anti_ai_hacker" / "ui" / "tray_app.py"


def test_demo_version_pin_matches_public_tag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTI_AI_HACKER_PERSONAL", raising=False)
    monkeypatch.delenv("ANTI_AI_HACKER_DEMO", raising=False)
    assert display_version(demo_mode=True) == f"v{__version__}-demo-windows"
    assert __version__ == "0.1.28"


def test_tray_menu_has_release_smoke_surfaces() -> None:
    """Tray source must expose Status, updates, live monitor, and exit."""
    source = TRAY_PATH.read_text(encoding="utf-8")
    for needle in (
        "prompt_update_check_result",
        "run_containment_offer",
        "on_check_result=self._updater_check_result",
    ):
        assert needle in source, f"tray missing release surface: {needle}"
    # Active (non-expired) menu only — skip module docstring / expired branch.
    active = source.split("def live_checked", 1)[1]
    for needle in (
        'Item("Open Status…"',
        'Item("Run lab eval now"',
        'Item("Report a miss…"',
        'Item("Check for updates…"',
        '"Live Threat Monitor"',
        '"Start on login"',
        'Item("Exit"',
    ):
        assert needle in active, f"active tray menu missing: {needle}"
    # Grouping: open/help → actions → updates → toggles → exit.
    open_i = active.index('Item("Open Status…"')
    eval_i = active.index('Item("Run lab eval now"')
    updates_i = active.index('Item("Check for updates…"')
    live_i = active.index('"Live Threat Monitor"')
    exit_i = active.index('Item("Exit"')
    assert open_i < eval_i < updates_i < live_i < exit_i


def test_tray_module_parses() -> None:
    source = TRAY_PATH.read_text(encoding="utf-8")
    ast.parse(source)


def test_update_dialog_contracts_exist() -> None:
    assert callable(prompt_update_check_result)
    assert callable(prompt_install_restart)
    assert callable(prompt_rebuild_now)
    assert callable(user_may_apply_remote)
    assert "Check for updates" in CHECK_RESULT_TITLE_OK
    assert "failed" in CHECK_RESULT_TITLE_FAIL.lower()


def test_update_dual_confirm_wording_in_source() -> None:
    """Install/restart confirm must stay a separate Yes/No after update-available."""
    updater = (
        REPO_ROOT / "anti_ai_hacker" / "ui" / "app_updater.py"
    ).read_text(encoding="utf-8")
    assert "Install and restart?" in updater
    assert "Rebuild now?" not in updater
    assert "Would you like to update?" in updater
    assert "do not need to re-run Setup" in updater
    assert "def user_may_apply_remote" in updater
    assert "prompt_rebuild_now" in updater
    assert "prompt_install_restart" in updater


def test_containment_chooser_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_QUARANTINE", str(tmp_path / "q"))
    target = tmp_path / "payload.bin"
    target.write_bytes(b"evil")
    candidate = ContainmentCandidate(
        candidate_id="smoke-c1",
        threat_id="smoke-t1",
        path=str(target),
        description="release smoke",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {target}",
    )

    ignored = apply_offer_decision(
        candidate, OfferDecision(choice="ignore")
    )
    assert ignored.action is Action.IGNORE
    assert target.exists()

    with pytest.raises(PermissionRequired):
        apply_offer_decision(
            candidate,
            OfferDecision(choice="quarantine", quarantine_confirmed=False),
        )
    with pytest.raises(PermissionRequired):
        apply_offer_decision(
            candidate,
            OfferDecision(choice="delete", delete_confirmed=False),
        )

    quarantined = apply_offer_decision(
        candidate,
        OfferDecision(choice="quarantine", quarantine_confirmed=True),
    )
    assert quarantined.ok
    assert quarantined.action is Action.QUARANTINE
    assert not target.exists()


def test_containment_confirm_copy_distinguishes_actions() -> None:
    candidate = ContainmentCandidate(
        candidate_id="smoke-c2",
        threat_id="smoke-t2",
        path=r"C:\ProgramData\Evil\payload.exe",
        description="release smoke",
        finding_category="file",
        finding_detail="synthetic",
    )
    q = describe_quarantine_confirm(candidate)
    d = describe_delete_confirm(candidate)
    assert "QUARANTINE" in q.upper()
    assert "NOT a permanent delete" in q or "recoverable" in q.lower()
    assert "PERMANENT DELETE" in d.upper() or "permanently" in d.lower()
    assert "quarantine" in d.lower()  # must warn delete ≠ quarantine


def test_release_smoke_helper_checks() -> None:
    """Exercise harness helpers without re-entering pytest (no nested smoke)."""
    pins = release_smoke.check_version_pins(REPO_ROOT)
    assert pins.ok, pins.detail
    demo_pkg = release_smoke.check_packaging_paths(
        REPO_ROOT, release_smoke.DEMO_PACKAGING, "demo_packaging"
    )
    assert demo_pkg.ok, demo_pkg.detail
    personal = release_smoke.check_packaging_paths(
        REPO_ROOT, release_smoke.PERSONAL_PACKAGING, "personal_packaging"
    )
    assert personal.ok, personal.detail
    on_demand = release_smoke.check_personal_on_demand(REPO_ROOT)
    assert on_demand.ok, on_demand.detail
    gate = release_smoke.check_demo_publish_gate(REPO_ROOT)
    assert gate.ok, gate.detail
