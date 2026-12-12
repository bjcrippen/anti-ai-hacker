#!/usr/bin/env python3
"""Fail when usability-facing docs / disclaimers drift from shipped features.

Tied to the usability coding bot disclaimer gate: Status, consent, install,
demo docs, and bots docs must describe live threat monitor + confirm-gated
quarantine/delete, local mirror authority, 2 PM Pacific minor schedule, and
must not claim removed X posting or optional research/update tray toggles.

Canonical product truths enforced here (not version pins — see
``tools/check_version_sync.py`` for those).
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Current product surfaces (not historical release-note archaeology).
CURRENT_SURFACES: tuple[str, ...] = (
    "README.md",
    "docs/DEMO.md",
    "docs/bots.md",
    "docs/community-intel-responder.md",
    "docs/grok-api.md",
    "docs/personal-windows-release.md",
    "community-intel-responder/knowledge/README.md",
    "community-intel-responder/knowledge/bots.md",
    "community-intel-responder/knowledge/community-ai-threat-intel.snapshot.md",
    "anti_ai_hacker/ui/live_monitor.py",
    "anti_ai_hacker/ui/miss_consent.py",
    "anti_ai_hacker/ui/miss_telemetry.py",
    "anti_ai_hacker/ui/status_window.py",
    "anti_ai_hacker/data/daily_posts.json",
    "packaging/windows/install.ps1",
    "packaging/windows/anti_ai_hacker_demo.iss",
)

# Stale user-facing phrases that conflict with shipped containment / schedule.
FORBIDDEN_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "stale_5pm_schedule",
        "user-facing schedule must say 2 PM Pacific (not 5 PM); "
        "daily_5pm token alone is fine",
        re.compile(r"\b5\s*PM\s+Pacific\b", re.IGNORECASE),
    ),
    (
        "detection_only_no_remediation",
        "must not claim detection-only / no auto-remediation — "
        "confirm-gated quarantine/delete ships",
        re.compile(
            r"(detection\s+only(?:\s*[,—\-]\s*|\s+)?(?:no\s+auto-?remediation)?"
            r"|no\s+auto-?remediation"
            r"|Detection\s*\+\s*status\s+surface\s+only)",
            re.IGNORECASE,
        ),
    ),
    (
        "optional_x_posting",
        "optional X / Twitter posting was removed from the product "
        "(phrases like 'no optional X' are allowed)",
        re.compile(
            r"(?<!no )"
            r"(?:optional\s+X(?:\s*/\s*Twitter)?\s+posting"
            r"|Post\s+Defense\s+Updates\s+to\s+X"
            r"|x_credentials\.json)",
            re.IGNORECASE,
        ),
    ),
    (
        "optional_research_tray_toggles",
        "research / auto-update bots are always-on (no optional tray toggles)",
        re.compile(
            r"Tray\s+toggles\s*\([^)]*\).*?(?:Research\s+Bot|Auto-Update\s+Bot)"
            r"|toggle[s]?\s+(?:for\s+)?(?:the\s+)?(?:Research\s+Bot|Auto-Update\s+Bot)",
            re.IGNORECASE,
        ),
    ),
    (
        "synthetic_only_tray",
        "tray path is not synthetic-only / no host monitoring",
        re.compile(
            r"synthetic-only\s*/\s*no\s+host\s+monitoring",
            re.IGNORECASE,
        ),
    ),
)

# Required substrings / regexes per path (usability accuracy anchors).
REQUIRED_MARKERS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "README.md",
        "confirm-gated containment",
        re.compile(r"quarantine|containment", re.IGNORECASE),
    ),
    (
        "README.md",
        "local mirror / authority gate",
        re.compile(
            r"(local\s+mirror|authority_allows_remote_apply)",
            re.IGNORECASE,
        ),
    ),
    (
        "docs/DEMO.md",
        "quarantine/delete after confirm (not silent)",
        re.compile(
            r"(quarantine|delete).{0,80}(confirm|never\s+silent)"
            r"|(confirm|never\s+silent).{0,80}(quarantine|delete)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "docs/bots.md",
        "always-on research/update (no optional X)",
        re.compile(
            r"(always\s+on|always-on).{0,120}(no\s+optional\s+X|no\s+tray\s+toggles)"
            r"|(no\s+optional\s+X).{0,80}(Twitter\s+posting)?",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "docs/bots.md",
        "2 PM Pacific schedule near daily_5pm legacy token",
        re.compile(
            r"daily_5pm.{0,160}2\s*PM\s+Pacific|2\s*PM\s+Pacific.{0,160}daily_5pm",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "community-intel-responder/knowledge/community-ai-threat-intel.snapshot.md",
        "2 PM Pacific schedule near daily_5pm legacy token",
        re.compile(
            r"daily_5pm.{0,160}2\s*PM\s+Pacific|2\s*PM\s+Pacific.{0,160}daily_5pm",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "anti_ai_hacker/ui/miss_consent.py",
        "consent prompt uses 2 PM Pacific",
        re.compile(r"2\s*PM\s+Pacific", re.IGNORECASE),
    ),
    (
        "anti_ai_hacker/ui/miss_consent.py",
        "deny does not block install/use",
        re.compile(
            r"Denying does NOT block install|does not block install",
            re.IGNORECASE,
        ),
    ),
    (
        "anti_ai_hacker/data/daily_posts.json",
        "Status about daily-post seed mentions quarantine/delete confirm",
        re.compile(
            r"(quarantine|delete).{0,100}confirm|confirm.{0,100}(quarantine|delete)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "anti_ai_hacker/ui/status_window.py",
        "Status about strip loads latest daily post",
        re.compile(r"latest_daily_post", re.IGNORECASE),
    ),
    (
        "anti_ai_hacker/ui/live_monitor.py",
        "module doc mentions confirm-gated quarantine/delete",
        re.compile(
            r"(quarantine|delete).{0,120}(confirm|explicit\s+user)"
            r"|(confirm|explicit\s+user).{0,120}(quarantine|delete)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "packaging/windows/install.ps1",
        "install consent uses 2 PM Pacific",
        re.compile(r"2\s*PM\s+Pacific", re.IGNORECASE),
    ),
    (
        "packaging/windows/install.ps1",
        "install finish copy mentions quarantine/delete confirm",
        re.compile(
            r"(quarantine|delete).{0,100}confirm|confirm.{0,100}(quarantine|delete)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "packaging/windows/anti_ai_hacker_demo.iss",
        "Setup consent uses 2 PM Pacific",
        re.compile(r"2\s*PM\s+Pacific", re.IGNORECASE),
    ),
    (
        "packaging/windows/anti_ai_hacker_demo.iss",
        "Setup consent mentions quarantine/delete confirm",
        re.compile(
            r"(quarantine|delete).{0,100}confirm|confirm.{0,100}(quarantine|delete)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
)


@dataclass(frozen=True)
class DriftFinding:
    """One docs/disclaimer drift hit."""

    path: str
    rule: str
    detail: str
    line: int | None = None

    def format(self) -> str:
        loc = f"{self.path}:{self.line}" if self.line else self.path
        return f"{loc} [{self.rule}]: {self.detail}"


def _read(root: Path, relative: str) -> str:
    return (root / relative).read_text(encoding="utf-8")


def _line_number(text: str, start: int) -> int:
    return text.count("\n", 0, start) + 1


def _is_allowed_5pm_context(line: str) -> bool:
    """Allow mentioning stale 5 PM only when clarifying it is wrong/legacy."""
    lower = line.lower()
    return any(
        marker in lower
        for marker in (
            "stale 5 pm",
            "not stale 5 pm",
            "not 5 pm",
            "(not 5 pm",
            "legacy",
            "formerly 5 pm",
            "was 5 pm",
        )
    )


def find_forbidden_hits(root: Path) -> list[DriftFinding]:
    findings: list[DriftFinding] = []
    for relative in CURRENT_SURFACES:
        path = root / relative
        if not path.is_file():
            findings.append(
                DriftFinding(
                    path=relative,
                    rule="missing_surface",
                    detail="expected usability surface file is missing",
                )
            )
            continue
        text = path.read_text(encoding="utf-8")
        for rule_id, detail, pattern in FORBIDDEN_PATTERNS:
            for match in pattern.finditer(text):
                line_no = _line_number(text, match.start())
                line = text.splitlines()[line_no - 1] if text else ""
                if rule_id == "stale_5pm_schedule" and _is_allowed_5pm_context(line):
                    continue
                # daily_5pm identifier is not the forbidden schedule phrase.
                if rule_id == "stale_5pm_schedule" and "daily_5pm" in match.group(0):
                    continue
                findings.append(
                    DriftFinding(
                        path=relative,
                        rule=rule_id,
                        detail=f"{detail} — matched {match.group(0)!r}",
                        line=line_no,
                    )
                )
    return findings


def find_missing_markers(root: Path) -> list[DriftFinding]:
    findings: list[DriftFinding] = []
    for relative, label, pattern in REQUIRED_MARKERS:
        path = root / relative
        if not path.is_file():
            findings.append(
                DriftFinding(
                    path=relative,
                    rule="missing_required_marker",
                    detail=f"missing file while requiring: {label}",
                )
            )
            continue
        text = path.read_text(encoding="utf-8")
        if not pattern.search(text):
            findings.append(
                DriftFinding(
                    path=relative,
                    rule="missing_required_marker",
                    detail=f"required usability marker absent: {label}",
                )
            )
    return findings


def find_drift(root: Path) -> list[DriftFinding]:
    """Return all drift findings (forbidden + missing required)."""
    return find_forbidden_hits(root) + find_missing_markers(root)


def format_report(findings: list[DriftFinding]) -> str:
    if not findings:
        return (
            "OK: usability docs/disclaimers match shipped features "
            f"({len(CURRENT_SURFACES)} surfaces checked)"
        )
    lines = [
        "Docs / disclaimer drift detected (usability gate):",
        "",
    ]
    for item in findings:
        lines.append(f"  - {item.format()}")
    lines.extend(
        [
            "",
            "Fix copy to match: confirm-gated quarantine/delete, local mirror "
            "authority, 2 PM Pacific minor schedule, always-on research/update "
            "(no optional X). See Project docs/docs-drift-bot.md.",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Fail when Anti AI Hacker usability docs/disclaimers drift "
            "from shipped features."
        ),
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
        findings = find_drift(root)
    except OSError as exc:
        print(f"Docs drift check error: {exc}", file=sys.stderr)
        return 2

    report = format_report(findings)
    if findings:
        print(report, file=sys.stderr)
        return 1
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
