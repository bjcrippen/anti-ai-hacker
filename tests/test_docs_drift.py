"""Tests for the usability-tied docs / disclaimer drift guard."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from tools.check_docs_drift import (
    CURRENT_SURFACES,
    find_drift,
    find_forbidden_hits,
    format_report,
    main,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")


def _clean_surface_tree() -> dict[str, str]:
    """Minimal tree that satisfies CURRENT_SURFACES + required markers."""
    files: dict[str, str] = {}
    for relative in CURRENT_SURFACES:
        if relative == "README.md":
            files[relative] = """
                # Anti AI Hacker
                Confirm-gated quarantine containment. Local mirror authority
                via authority_allows_remote_apply.
                """
        elif relative == "docs/DEMO.md":
            files[relative] = """
                # Demo
                May offer quarantine/delete for installed payloads after confirm;
                never silent remediation.
                """
        elif relative == "docs/bots.md":
            files[relative] = """
                # Bots
                Research and auto-update bots are always on. There are no tray
                toggles and no optional X / Twitter posting.
                Rows use build_track daily_5pm. The daily_5pm token is legacy;
                the schedule is 2 PM Pacific.
                """
        elif (
            relative
            == "community-intel-responder/knowledge/community-ai-threat-intel.snapshot.md"
        ):
            files[relative] = """
                # CIR threat-intel snapshot
                Minor track uses build_track daily_5pm (legacy token);
                the schedule is 2 PM Pacific.
                """
        elif relative == "anti_ai_hacker/ui/miss_consent.py":
            files[relative] = '''
                CONSENT_PROMPT_TEXT = (
                    "minor misses follow the daily 2 PM Pacific build. "
                    "Denying does NOT block install or using Anti AI Hacker."
                )
                '''
        elif relative == "anti_ai_hacker/ui/status_window.py":
            files[relative] = '''
                from anti_ai_hacker.ui.daily_posts import latest_daily_post
                post = latest_daily_post()
                '''
        elif relative == "anti_ai_hacker/data/daily_posts.json":
            files[relative] = """
                {
                  "posts": [
                    {
                      "id": 1,
                      "text": "Installed-payload hits can offer quarantine/delete after confirm."
                    }
                  ]
                }
                """
        elif relative == "anti_ai_hacker/ui/live_monitor.py":
            files[relative] = '''
                """
                Hits may enqueue a quarantine/delete offer; actions never run
                without explicit user confirmation.
                """
                '''
        elif relative == "packaging/windows/install.ps1":
            files[relative] = """
                Write-Host "minor = 2 PM Pacific."
                Write-Host "offer quarantine/delete after confirm; never silent."
                """
        elif relative == "packaging/windows/anti_ai_hacker_demo.iss":
            files[relative] = """
                ; minor = 2 PM Pacific.
                ; quarantine/delete only after you confirm (never silent).
                """
        else:
            files[relative] = f"# placeholder for {relative}\n"
    return files


def test_repo_docs_currently_in_sync() -> None:
    findings = find_drift(REPO_ROOT)
    assert findings == [], format_report(findings)


def test_clean_fixture_tree_passes(tmp_path: Path) -> None:
    _write_tree(tmp_path, _clean_surface_tree())
    assert find_drift(tmp_path) == []


def test_stale_5pm_is_flagged(tmp_path: Path) -> None:
    files = _clean_surface_tree()
    files["anti_ai_hacker/ui/miss_consent.py"] = textwrap.dedent(
        '''
        CONSENT_PROMPT_TEXT = (
            "minor misses follow the daily 5 PM Pacific build. "
            "Denying does NOT block install or using Anti AI Hacker."
        )
        '''
    ).lstrip("\n")
    _write_tree(tmp_path, files)

    hits = find_forbidden_hits(tmp_path)
    assert any(h.rule == "stale_5pm_schedule" for h in hits)
    assert any("miss_consent.py" in h.path for h in hits)


def test_detection_only_copy_is_flagged(tmp_path: Path) -> None:
    files = _clean_surface_tree()
    files["docs/DEMO.md"] = (
        "Detection + status surface only; no auto-remediation.\n"
    )
    _write_tree(tmp_path, files)

    hits = find_forbidden_hits(tmp_path)
    assert any(h.rule == "detection_only_no_remediation" for h in hits)


def test_no_optional_x_negation_is_allowed(tmp_path: Path) -> None:
    files = _clean_surface_tree()
    _write_tree(tmp_path, files)
    hits = [h for h in find_forbidden_hits(tmp_path) if h.rule == "optional_x_posting"]
    assert hits == []


def test_claiming_optional_x_is_flagged(tmp_path: Path) -> None:
    files = _clean_surface_tree()
    files["README.md"] = (
        "Includes optional X posting and quarantine. Local mirror gate.\n"
    )
    _write_tree(tmp_path, files)

    hits = find_forbidden_hits(tmp_path)
    assert any(h.rule == "optional_x_posting" for h in hits)


def test_missing_required_marker_is_flagged(tmp_path: Path) -> None:
    files = _clean_surface_tree()
    files["anti_ai_hacker/ui/status_window.py"] = 'text=("Live Threat Monitor only.")\n'
    _write_tree(tmp_path, files)

    findings = find_drift(tmp_path)
    assert any(h.rule == "missing_required_marker" for h in findings)
    assert any("status_window.py" in h.path for h in findings)


def test_missing_daily_posts_seed_marker_is_flagged(tmp_path: Path) -> None:
    files = _clean_surface_tree()
    files["anti_ai_hacker/data/daily_posts.json"] = '{"posts":[{"id":1,"text":"hi"}]}\n'
    _write_tree(tmp_path, files)

    findings = find_drift(tmp_path)
    assert any(h.rule == "missing_required_marker" for h in findings)
    assert any("daily_posts.json" in h.path for h in findings)


def test_main_exits_nonzero_on_drift(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = _clean_surface_tree()
    files["packaging/windows/install.ps1"] = (
        'Write-Host "minor = 5 PM Pacific."\n'
        'Write-Host "detection only — no auto-remediation."\n'
    )
    _write_tree(tmp_path, files)

    code = main(["--root", str(tmp_path)])
    captured = capsys.readouterr()
    assert code == 1
    assert "install.ps1" in captured.err


def test_main_exits_zero_when_clean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_tree(tmp_path, _clean_surface_tree())
    code = main(["--root", str(tmp_path)])
    captured = capsys.readouterr()
    assert code == 0
    assert "OK:" in captured.out
