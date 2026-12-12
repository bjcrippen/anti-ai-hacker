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

    for iss_path in (
        "packaging/windows/anti_ai_hacker_demo.iss",
        "packaging/windows/anti_ai_hacker_personal.iss",
    ):
        iss_text = _read(root, iss_path)
        pins.append(
            VersionPin(
                path=iss_path,
                label="MyAppVersion",
                value=_require_match(
                    iss_text,
                    r'^#define\s+MyAppVersion\s+"([^"]+)"',
                    f"{iss_path} MyAppVersion",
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


def _replace_once(text: str, pattern: str, replacement: str, where: str) -> str:
    new_text, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"Could not rewrite version in {where}")
    return new_text


def apply_sync_fixes(
    root: Path,
    *,
    expected: str | None = None,
) -> list[str]:
    """
    Rewrite mismatched product pins to match canonical ``__version__``.

    Does **not** change ``anti_ai_hacker/__init__.py`` (canonical source).
    Returns relative paths that were modified. Used by the app→bot feedback
    loop for ``version_mismatch`` rows (local apply before PR).
    """
    canon, mismatches = find_mismatches(root, expected=expected)
    if not mismatches:
        return []

    changed: list[str] = []
    # Group by path — a file may contribute multiple pin labels.
    by_path: dict[str, list[VersionMismatch]] = {}
    for item in mismatches:
        by_path.setdefault(item.path, []).append(item)

    for rel, items in by_path.items():
        path = root / rel
        text = path.read_text(encoding="utf-8")
        original = text
        for item in items:
            if item.path == "anti_ai_hacker/__init__.py":
                continue
            if item.label == "project.version":
                text = _replace_once(
                    text,
                    r'^(version\s*=\s*")[^"]+(")',
                    rf"\g<1>{canon}\2",
                    rel,
                )
            elif item.label == "DisplayVersion":
                text = _replace_once(
                    text,
                    r'(DisplayVersion"\s+-Value\s+")[^"]+(")',
                    rf"\g<1>{canon}\2",
                    rel,
                )
            elif item.label == "MyAppVersion":
                text = _replace_once(
                    text,
                    r'^(#define\s+MyAppVersion\s+")[^"]+(")',
                    rf"\g<1>{canon}\2",
                    rel,
                )
            elif item.label == "ProductTag":
                text = _replace_once(
                    text,
                    r'^(\s*\[string\]\$ProductTag\s*=\s*"v?)[^"]+(")',
                    rf"\g<1>{canon}\2",
                    rel,
                )
            elif item.label == "product_version":
                text = _replace_once(
                    text,
                    r'(product_version\s*=\s*")[^"]+(")',
                    rf"\g<1>{canon}\2",
                    rel,
                )
            elif item.label == "User-Agent product version":
                text = _replace_once(
                    text,
                    r'(AntiAIHacker-LocalMirror-PS/)[^"]+(")',
                    rf"\g<1>{canon}\2",
                    rel,
                )
            elif item.label == 'assert __version__ == "…"':
                text = _replace_once(
                    text,
                    r'(assert\s+__version__\s*==\s*")[^"]+(")',
                    rf"\g<1>{canon}\2",
                    rel,
                )
            elif item.label == "latest ## X.Y.Z heading":
                # Only rewrite the first release heading + bold pin in that section.
                text = _replace_once(
                    text,
                    r"^(##\s+)\d+\.\d+\.\d+(\b)",
                    rf"\g<1>{canon}\2",
                    rel,
                )
                bold = re.sub(
                    r"(\*\*)\d+\.\d+\.\d+(\*\*)",
                    rf"\g<1>{canon}\2",
                    text,
                    count=1,
                )
                if bold != text:
                    text = bold
            else:
                raise ValueError(f"No rewrite rule for pin label {item.label!r}")
        if text != original:
            path.write_text(text, encoding="utf-8")
            changed.append(rel)
    return changed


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
    parser.add_argument(
        "--fix",
        action="store_true",
        help=(
            "Rewrite mismatched pins to match anti_ai_hacker/__init__.py "
            "__version__ (feedback-loop / operator use)."
        ),
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        expected, mismatches = find_mismatches(root)
    except (OSError, ValueError) as exc:
        print(f"Version sync check error: {exc}", file=sys.stderr)
        return 2

    if args.fix and mismatches:
        try:
            changed = apply_sync_fixes(root, expected=expected)
        except (OSError, ValueError) as exc:
            print(f"Version sync fix error: {exc}", file=sys.stderr)
            return 2
        print(f"Fixed {len(changed)} file(s) to {expected}:")
        for rel in changed:
            print(f"  - {rel}")
        expected, mismatches = find_mismatches(root)

    report = format_report(expected, mismatches)
    if mismatches:
        print(report, file=sys.stderr)
        return 1
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
