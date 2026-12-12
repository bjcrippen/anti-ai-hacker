"""Tests for the permanent product version-drift guard."""

from __future__ import annotations

import re
import textwrap
from pathlib import Path

import pytest

from tools.check_version_sync import (
    collect_pins,
    find_mismatches,
    format_report,
    main,
    read_canonical_version,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")


def _synced_tree(version: str = "9.9.9") -> dict[str, str]:
    return {
        "anti_ai_hacker/__init__.py": f'''
            """fixture package"""
            __version__ = "{version}"
            ''',
        "pyproject.toml": f'''
            [project]
            name = "anti-ai-hacker"
            version = "{version}"
            ''',
        "packaging/windows/install.ps1": f'''
            New-ItemProperty -Path $UninstallKey -Name "DisplayVersion" -Value "{version}" -PropertyType String -Force | Out-Null
            ''',
        "packaging/windows/anti_ai_hacker_demo.iss": f'''
            #define MyAppVersion "{version}"
            ''',
        "packaging/windows/anti_ai_hacker_personal.iss": f'''
            #define MyAppVersion "{version}"
            ''',
        "packaging/windows/Initialize-LocalMirror.ps1": f'''
            param(
                [string]$ProductTag = "v{version}"
            )
            $authority = [ordered]@{{
                product_version         = "{version}"
            }}
            ''',
        "packaging/windows/Compare-LocalMirror.ps1": f'''
            $headers = @{{
                "User-Agent"           = "AntiAIHacker-LocalMirror-PS/{version}"
            }}
            ''',
        "tests/test_build_version.py": f'''
            from anti_ai_hacker import __version__
            assert __version__ == "{version}"
            ''',
        "docs/RELEASE_NOTES.md": f'''
            # Release notes

            ## {version} — fixture release

            - Packaging DisplayVersion / `__version__`: **{version}**.

            ## Unreleased — later notes

            - pending
            ''',
        "community-intel-responder/knowledge/RELEASE_NOTES.md": f'''
            # Release notes

            ## {version} — fixture release

            - Packaging DisplayVersion / `__version__`: **{version}**.
            ''',
    }


def test_repo_pins_are_currently_in_sync() -> None:
    expected, mismatches = find_mismatches(REPO_ROOT)
    assert mismatches == [], format_report(expected, mismatches)
    assert re.fullmatch(r"\d+\.\d+\.\d+", expected)


def test_canonical_version_matches_package_import() -> None:
    from anti_ai_hacker import __version__

    assert read_canonical_version(REPO_ROOT) == __version__


def test_collect_pins_covers_audit_set() -> None:
    paths = {pin.path for pin in collect_pins(REPO_ROOT)}
    assert "anti_ai_hacker/__init__.py" in paths
    assert "pyproject.toml" in paths
    assert "packaging/windows/install.ps1" in paths
    assert "packaging/windows/anti_ai_hacker_demo.iss" in paths
    assert "packaging/windows/anti_ai_hacker_personal.iss" in paths
    assert "packaging/windows/Initialize-LocalMirror.ps1" in paths
    assert "packaging/windows/Compare-LocalMirror.ps1" in paths
    assert "tests/test_build_version.py" in paths
    assert "docs/RELEASE_NOTES.md" in paths
    assert "community-intel-responder/knowledge/RELEASE_NOTES.md" in paths


def test_synced_fixture_tree_passes(tmp_path: Path) -> None:
    _write_tree(tmp_path, _synced_tree("1.2.3"))
    expected, mismatches = find_mismatches(tmp_path)
    assert expected == "1.2.3"
    assert mismatches == []


def test_pyproject_drift_names_file_and_values(tmp_path: Path) -> None:
    files = _synced_tree("1.2.3")
    files["pyproject.toml"] = textwrap.dedent(
        """
        [project]
        name = "anti-ai-hacker"
        version = "1.2.2"
        """
    ).lstrip("\n")
    _write_tree(tmp_path, files)

    expected, mismatches = find_mismatches(tmp_path)
    assert expected == "1.2.3"
    assert len(mismatches) == 1
    item = mismatches[0]
    assert item.path == "pyproject.toml"
    assert item.expected == "1.2.3"
    assert item.actual == "1.2.2"
    report = format_report(expected, mismatches)
    assert "pyproject.toml" in report
    assert "'1.2.3'" in report
    assert "'1.2.2'" in report


def test_display_version_and_release_notes_drift(tmp_path: Path) -> None:
    files = _synced_tree("2.0.0")
    files["packaging/windows/install.ps1"] = (
        'New-ItemProperty -Path $UninstallKey -Name "DisplayVersion" '
        '-Value "1.9.9" -PropertyType String -Force | Out-Null\n'
    )
    files["docs/RELEASE_NOTES.md"] = textwrap.dedent(
        """
        # Release notes

        ## 1.9.9 — stale

        - notes
        """
    ).lstrip("\n")
    _write_tree(tmp_path, files)

    expected, mismatches = find_mismatches(tmp_path)
    assert expected == "2.0.0"
    by_path = {(m.path, m.label): m for m in mismatches}
    assert by_path[("packaging/windows/install.ps1", "DisplayVersion")].actual == "1.9.9"
    assert by_path[("docs/RELEASE_NOTES.md", "latest ## X.Y.Z heading")].actual == "1.9.9"


def test_main_exits_nonzero_on_drift(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    files = _synced_tree("3.0.0")
    files["tests/test_build_version.py"] = (
        'from anti_ai_hacker import __version__\nassert __version__ == "2.9.9"\n'
    )
    _write_tree(tmp_path, files)

    code = main(["--root", str(tmp_path)])
    captured = capsys.readouterr()
    assert code == 1
    assert "tests/test_build_version.py" in captured.err
    assert "'3.0.0'" in captured.err
    assert "'2.9.9'" in captured.err


def test_main_exits_zero_when_synced(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write_tree(tmp_path, _synced_tree("4.5.6"))
    code = main(["--root", str(tmp_path)])
    captured = capsys.readouterr()
    assert code == 0
    assert "4.5.6" in captured.out


def test_fix_rewrites_drifted_pins(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from tools.check_version_sync import apply_sync_fixes

    files = _synced_tree("5.0.0")
    files["pyproject.toml"] = textwrap.dedent(
        """
        [project]
        name = "anti-ai-hacker"
        version = "4.9.9"
        """
    ).lstrip("\n")
    files["packaging/windows/install.ps1"] = (
        'New-ItemProperty -Path $UninstallKey -Name "DisplayVersion" '
        '-Value "4.9.9" -PropertyType String -Force | Out-Null\n'
    )
    _write_tree(tmp_path, files)

    expected, before = find_mismatches(tmp_path)
    assert expected == "5.0.0"
    assert len(before) >= 2

    changed = apply_sync_fixes(tmp_path, expected=expected)
    assert "pyproject.toml" in changed
    assert "packaging/windows/install.ps1" in changed
    _, after = find_mismatches(tmp_path)
    assert after == []

    code = main(["--root", str(tmp_path), "--fix"])
    captured = capsys.readouterr()
    assert code == 0
    assert "5.0.0" in captured.out
