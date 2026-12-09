"""Static regression guards for owner-PC local-mirror PowerShell scripts.

Live PC sync (2026-12-08) hit three Windows PowerShell 5.1 failures:
  1. Sync-LocalMirror.ps1 parse error on bare ``$compareExit (`` in a string
  2. Compare-LocalMirror.ps1 URL ``$RelPath?ref=`` eaten as a variable name
  3. UTF-8 em-dashes without BOM rejected by Windows PowerShell parser

These tests lock the safe forms. They do not execute PowerShell (no Windows
runtime on CI); owner-PC manual verify: Sync-LocalMirror.ps1 -TargetSha origin/main
after ``git config core.autocrlf false``.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SYNC = REPO_ROOT / "packaging" / "windows" / "Sync-LocalMirror.ps1"
COMPARE = REPO_ROOT / "packaging" / "windows" / "Compare-LocalMirror.ps1"


def _code_lines(text: str) -> list[str]:
    """Return non-comment, non-help lines (rough; enough for these guards)."""
    out: list[str] = []
    in_help = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("<#"):
            in_help = True
            continue
        if in_help:
            if "#>" in stripped:
                in_help = False
            continue
        if stripped.startswith("#"):
            continue
        out.append(line)
    return out


def test_sync_compare_exit_uses_braced_variable() -> None:
    text = SYNC.read_text(encoding="utf-8")
    code = "\n".join(_code_lines(text))
    assert "${compareExit}" in code
    # Bare "$compareExit (" after Write-Host is the live parse failure.
    assert not re.search(r'Write-Host\s+"[^"]*\$compareExit\s*\(', code)


def test_compare_contents_url_braces_relpath() -> None:
    text = COMPARE.read_text(encoding="utf-8")
    code = "\n".join(_code_lines(text))
    assert "${RelPath}" in code
    assert not re.search(r"\$RelPath\?ref=", code)
    assert "/contents/${RelPath}?ref=" in code


def test_mirror_ps1_scripts_use_ascii_hyphens_only() -> None:
    for path in (SYNC, COMPARE):
        raw = path.read_bytes()
        text = raw.decode("utf-8")
        assert "\u2014" not in text, f"em-dash in {path.name}"
        assert "\u2013" not in text, f"en-dash in {path.name}"


def test_compare_documents_autocrlf_lf_digests() -> None:
    text = COMPARE.read_text(encoding="utf-8")
    assert "core.autocrlf false" in text
    assert "LF" in text
