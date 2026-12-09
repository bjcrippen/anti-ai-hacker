#!/usr/bin/env python3
"""Fail when product version pins disagree across packaging / docs / metadata.

Canonical pin: ``anti_ai_hacker/__init__.py`` ``__version__``.
All other product pins from the version-mismatch audit must match it.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

SEMVER_RE = re.compile(r"\d+\.\d+\.\d+")


@dataclass(frozen=True)
class VersionPin:
    """One declared product version location."""

    path: str
    label: str
    value: str


@dataclass(frozen=True)
class VersionMismatch:
    """A pin that does not match the canonical expected version."""

    path: str
    label: str
    expected: str
    actual: str

    def format(self) -> str:
        return (
            f"{self.path} ({self.label}): expected {self.expected!r}, "
            f"got {self.actual!r}"
        )


def _read(root: Path, relative: str) -> str:
    return (root / relative).read_text(encoding="utf-8")


def _require_match(text: str, pattern: str, where: str) -> str:
    match = re.search(pattern, text, flags=re.MULTILINE)
    if not match:
        raise ValueError(f"Could not find version in {where}")
    return match.group(1)


def read_canonical_version(root: Path) -> str:
    text = _read(root, "anti_ai_hacker/__init__.py")
    return _require_match(
        text,
        r'^__version__\s*=\s*"([^"]+)"',
        "anti_ai_hacker/__init__.py",
    )


def collect_pins(root: Path) -> list[VersionPin]:
    """Collect every product pin the audit treats as a current version source."""
    pins: list[VersionPin] = []

    init_version = read_canonical_version(root)
    pins.append(
        VersionPin(
            path="anti_ai_hacker/__init__.py",
            label="__version__",
            value=init_version,
        )
    )

    pyproject = _read(root, "pyproject.toml")
    pins.append(
        VersionPin(
            path="pyproject.toml",
            label="project.version",
            value=_require_match(
                pyproject,
                r'^version\s*=\s*"([^"]+)"',
                "pyproject.toml",
            ),
        )
    )

    install_ps1 = _read(root, "packaging/windows/install.ps1")
    pins.append(
        VersionPin(
            path="packaging/windows/install.ps1",
            label="DisplayVersion",
            value=_require_match(
                install_ps1,
                r'DisplayVersion"\s+-Value\s+"([^"]+)"',
                "packaging/windows/install.ps1 DisplayVersion",
            ),
        )
    )

    init_mirror = _read(root, "packaging/windows/Initialize-LocalMirror.ps1")
    product_tag = _require_match(
        init_mirror,
        r'\$ProductTag\s*=\s*"v?([^"]+)"',
        "packaging/windows/Initialize-LocalMirror.ps1 ProductTag",
    )
    pins.append(
        VersionPin(
            path="packaging/windows/Initialize-LocalMirror.ps1",
            label="ProductTag",
            value=product_tag,
        )
    )
    pins.append(
        VersionPin(
            path="packaging/windows/Initialize-LocalMirror.ps1",
            label="product_version",
            value=_require_match(
                init_mirror,
                r'product_version\s*=\s*"([^"]+)"',
                "packaging/windows/Initialize-LocalMirror.ps1 product_version",
            ),
        )
    )

    compare_ps1 = _read(root, "packaging/windows/Compare-LocalMirror.ps1")
    pins.append(
        VersionPin(
            path="packaging/windows/Compare-LocalMirror.ps1",
            label="User-Agent product version",
            value=_require_match(
                compare_ps1,
                r'AntiAIHacker-LocalMirror-PS/([^"]+)"',
                "packaging/windows/Compare-LocalMirror.ps1 User-Agent",
            ),
        )
    )

    build_version_test = _read(root, "tests/test_build_version.py")
    pins.append(
        VersionPin(
            path="tests/test_build_version.py",
            label='assert __version__ == "…"',
            value=_require_match(
                build_version_test,
                r'assert\s+__version__\s*==\s*"([^"]+)"',
                "tests/test_build_version.py",
            ),
        )
    )

    for notes_path in (
        "docs/RELEASE_NOTES.md",
        "community-intel-responder/knowledge/RELEASE_NOTES.md",
    ):
        notes = _read(root, notes_path)
        latest = _latest_release_heading(notes, notes_path)
        pins.append(
            VersionPin(
                path=notes_path,
                label="latest ## X.Y.Z heading",
                value=latest,
            )
        )

    return pins


def _latest_release_heading(text: str, where: str) -> str:
    """First numbered release section (skips Unreleased / non-semver headings)."""
    for match in re.finditer(r"^##\s+(\d+\.\d+\.\d+)\b", text, flags=re.MULTILINE):
        return match.group(1)
    raise ValueError(f"Could not find ## X.Y.Z release heading in {where}")


def find_mismatches(
    root: Path,
    *,
    expected: str | None = None,
) -> tuple[str, list[VersionMismatch]]:
    """Return (expected_version, mismatches). Empty mismatches means in sync."""
    pins = collect_pins(root)
    if not pins:
        raise ValueError("No version pins found")
    canon = expected if expected is not None else pins[0].value
    if not SEMVER_RE.fullmatch(canon):
        raise ValueError(f"Canonical version is not semver X.Y.Z: {canon!r}")

    mismatches: list[VersionMismatch] = []
    for pin in pins:
        if pin.value != canon:
            mismatches.append(
                VersionMismatch(
                    path=pin.path,
                    label=pin.label,
                    expected=canon,
                    actual=pin.value,
                )
            )
    return canon, mismatches


def format_report(expected: str, mismatches: list[VersionMismatch]) -> str:
    if not mismatches:
        return f"OK: all product version pins match {expected}"
    lines = [
        f"Version drift detected (expected {expected} from "
        f"anti_ai_hacker/__init__.py):",
        "",
    ]
    for item in mismatches:
        lines.append(f"  - {item.format()}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail when Anti AI Hacker product version pins disagree.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root (default: detected from this file).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        expected, mismatches = find_mismatches(root)
    except (OSError, ValueError) as exc:
        print(f"Version sync check error: {exc}", file=sys.stderr)
        return 2

    report = format_report(expected, mismatches)
    if mismatches:
        print(report, file=sys.stderr)
        return 1
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
