"""Contracts for the Inno Setup Windows installer (no Windows compile required)."""

from __future__ import annotations

from pathlib import Path

from anti_ai_hacker import __version__

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGING = REPO_ROOT / "packaging" / "windows"


def test_demo_iss_ships_setup_exe_with_progress_defaults() -> None:
    text = (PACKAGING / "anti_ai_hacker_demo.iss").read_text(encoding="utf-8")
    assert f'#define MyAppVersion "{__version__}"' in text
    assert "OutputBaseFilename=AntiAIHacker-Demo-Setup" in text
    assert r"DefaultDirName={localappdata}\Programs\AntiAIHackerDemo" in text
    assert "AntiAIHacker-Demo.exe" in text
    assert "WizardStyle=modern" in text
    assert "PrivilegesRequired=lowest" in text
    assert "2 PM Pacific" in text
    assert "quarantine/delete" in text.lower() or "quarantine/delete" in text
    assert "CreateInputOptionPage" in text  # miss consent wizard page
    assert "system tray" in text
    assert "ExistingMissConsentDecision" in text
    assert "Content: AnsiString" in text  # LoadStringFromFile requires AnsiString
    assert "Research sharing for miss reports" in text
    assert "do not need to re-run Setup" in text
    assert "Double-click Setup installs" not in text


def test_personal_iss_ships_setup_exe() -> None:
    text = (PACKAGING / "anti_ai_hacker_personal.iss").read_text(encoding="utf-8")
    assert f'#define MyAppVersion "{__version__}"' in text
    assert "OutputBaseFilename=AntiAIHacker-Personal-Setup" in text
    assert r"DefaultDirName={localappdata}\Programs\AntiAIHackerPersonal" in text
    assert "AntiAIHacker-Personal.exe" in text
    assert "system tray" in text
    assert "ExistingMissConsentDecision" in text
    assert "Content: AnsiString" in text
    assert "do not need to re-run Setup" in text


def test_build_installer_script_exists_and_targets_iscc() -> None:
    script = (PACKAGING / "build_installer.ps1").read_text(encoding="utf-8")
    assert "ISCC.exe" in script
    assert "AntiAIHacker-Demo-Setup.exe" in script
    assert "AntiAIHacker-Personal-Setup.exe" in script
    assert "Inno Setup" in script


def test_demo_build_invokes_installer_wrapper() -> None:
    demo = (PACKAGING / "build_windows_demo.ps1").read_text(encoding="utf-8")
    assert "build_installer.ps1" in demo
    assert "AntiAIHacker-Demo-Setup.exe" in demo
    assert "install.ps1 -Demo" not in demo


def test_install_ps1_is_deprecated_not_primary() -> None:
    text = (PACKAGING / "install.ps1").read_text(encoding="utf-8")
    assert "DEPRECATED" in text
    assert "Setup.exe" in text


def test_workflows_install_inno_and_upload_setup() -> None:
    demo_wf = (
        REPO_ROOT / ".github" / "workflows" / "build-windows-exe.yml"
    ).read_text(encoding="utf-8")
    personal_wf = (
        REPO_ROOT / ".github" / "workflows" / "build-windows-personal.yml"
    ).read_text(encoding="utf-8")
    for text in (demo_wf, personal_wf):
        assert "innosetup" in text.lower()
        assert "ISCC.exe" in text
    assert "AntiAIHacker-Demo-Setup.exe" in demo_wf
    assert "AntiAIHacker-Personal-Setup.exe" in personal_wf
