#!/usr/bin/env python3
"""Release smoke-test bot harness for Demo (always) and Personal (on-demand).

Runs version-pin sync, curated pytest smoke for tray / update dialogs /
containment chooser, and packaging-path checks. Demo track is the default;
Personal track runs only when ``--personal`` / ``--track personal|both`` is set
(or env ``RELEASE_SMOKE_PERSONAL=1``).

Exit codes:
  0 — all selected checks passed
  1 — one or more checks failed
  2 — usage / configuration error
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

DEMO_PACKAGING = (
    "packaging/windows/build_windows_demo.ps1",
    "packaging/windows/anti_ai_hacker_demo.spec",
    "packaging/windows/demo_runtime_hook.py",
    "packaging/windows/anti_ai_hacker_demo.iss",
    "packaging/windows/build_installer.ps1",
)
PERSONAL_PACKAGING = (
    "packaging/windows/build_windows_personal.ps1",
    "packaging/windows/anti_ai_hacker_personal.spec",
    "packaging/windows/personal_runtime_hook.py",
    "packaging/windows/anti_ai_hacker_personal.iss",
    "packaging/windows/build_installer.ps1",
)

# Curated pytest modules that cover release surfaces without a Windows desktop.
SMOKE_PYTEST = (
    "tests/test_release_smoke.py",
    "tests/test_version_sync.py",
    "tests/test_build_version.py",
    "tests/test_windows_installer.py",
    "tests/test_update_shutdown.py",
    "tests/test_containment.py",
    "tests/test_user_feedback.py",
    "tests/test_demo_ui.py",
)


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class SmokeReport:
    track: str
    results: list[CheckResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.results)

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.results.append(CheckResult(name=name, ok=ok, detail=detail))

    def format_markdown(self) -> str:
        lines = [
            f"## Release smoke ({self.track})",
            "",
            "| Check | Result | Detail |",
            "|---|---|---|",
        ]
        for r in self.results:
            status = "PASS" if r.ok else "FAIL"
            detail = (r.detail or "").replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{r.name}` | **{status}** | {detail} |")
        lines.append("")
        lines.append(
            f"**Overall:** {'PASS' if self.ok else 'FAIL'} "
            f"— demo publish must not proceed on FAIL."
        )
        return "\n".join(lines) + "\n"


def _run(cmd: list[str], *, cwd: Path) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(cwd)},
        check=False,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out.strip()


def check_version_pins(root: Path) -> CheckResult:
    code, out = _run(
        [sys.executable, "-m", "tools.check_version_sync"],
        cwd=root,
    )
    detail = out.splitlines()[-1] if out else ("ok" if code == 0 else "failed")
    return CheckResult("version_pins", code == 0, detail)


def check_packaging_paths(root: Path, paths: tuple[str, ...], name: str) -> CheckResult:
    missing = [p for p in paths if not (root / p).is_file()]
    if missing:
        return CheckResult(name, False, "missing: " + ", ".join(missing))
    return CheckResult(name, True, f"{len(paths)} paths present")


def check_demo_publish_gate(root: Path) -> CheckResult:
    """Ensure the demo Windows workflow runs smoke before publish."""
    wf = root / ".github" / "workflows" / "build-windows-exe.yml"
    if not wf.is_file():
        return CheckResult("demo_publish_gate", False, "workflow missing")
    text = wf.read_text(encoding="utf-8")
    has_smoke_job = "release_smoke" in text or "release-smoke" in text or "name: smoke" in text
    has_needs = "needs:" in text and "smoke" in text
    reports = "Release smoke" in text or "release_smoke" in text
    if has_smoke_job and has_needs:
        return CheckResult(
            "demo_publish_gate",
            True,
            "demo build job needs smoke (gated)",
        )
    if reports:
        return CheckResult(
            "demo_publish_gate",
            True,
            "demo workflow reports smoke (advisory)",
        )
    return CheckResult(
        "demo_publish_gate",
        False,
        "demo publish path is neither gated nor reporting smoke",
    )


def check_personal_on_demand(root: Path) -> CheckResult:
    """Personal workflow must be workflow_dispatch-only (no push/schedule)."""
    wf = root / ".github" / "workflows" / "build-windows-personal.yml"
    if not wf.is_file():
        return CheckResult("personal_on_demand", False, "workflow missing")
    text = wf.read_text(encoding="utf-8")
    # Strip comments for a coarse trigger check.
    lines = [
        ln
        for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    joined = "\n".join(lines)
    if "workflow_dispatch:" not in joined:
        return CheckResult("personal_on_demand", False, "missing workflow_dispatch")
    # Parse crude on: block until the next top-level key (jobs:).
    on_block: list[str] = []
    in_on = False
    for ln in lines:
        if ln.startswith("on:"):
            in_on = True
            on_block.append(ln)
            continue
        if in_on:
            if ln and not ln[0].isspace() and not ln.startswith("on:"):
                break
            on_block.append(ln)
    on_text = "\n".join(on_block)
    for bad in ("schedule:", "push:", "pull_request:"):
        if bad in on_text:
            return CheckResult(
                "personal_on_demand",
                False,
                f"personal workflow has automatic trigger {bad.rstrip(':')}",
            )
    return CheckResult("personal_on_demand", True, "workflow_dispatch only")


def check_pytest_smoke(root: Path) -> CheckResult:
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "--tb=line",
        *SMOKE_PYTEST,
    ]
    code, out = _run(cmd, cwd=root)
    # Prefer the summary line (e.g. "12 passed"); on failure keep a short tail.
    summary = ""
    for line in reversed(out.splitlines()):
        if "passed" in line or "failed" in line or "error" in line:
            summary = line.strip()
            break
    if code != 0:
        fail_lines = [
            ln.strip()
            for ln in out.splitlines()
            if ln.strip().startswith("FAILED") or ln.strip().startswith("ERROR")
        ]
        if fail_lines:
            summary = (summary + " | " if summary else "") + "; ".join(fail_lines[:5])
        elif not summary:
            summary = out[-500:] if out else f"exit {code}"
    elif not summary:
        summary = out[-400:] if out else f"exit {code}"
    return CheckResult("pytest_smoke", code == 0, summary)


def run_smoke(*, root: Path, include_personal: bool) -> SmokeReport:
    track = "demo+personal" if include_personal else "demo"
    report = SmokeReport(track=track)

    report.results.append(check_version_pins(root))
    report.results.append(check_packaging_paths(root, DEMO_PACKAGING, "demo_packaging"))
    report.results.append(check_demo_publish_gate(root))
    report.results.append(check_pytest_smoke(root))

    if include_personal:
        report.results.append(
            check_packaging_paths(root, PERSONAL_PACKAGING, "personal_packaging")
        )
        report.results.append(check_personal_on_demand(root))

    return report


def _write_step_summary(report: SmokeReport) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(report.format_markdown())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Anti AI Hacker release smoke-test bot. "
            "Demo track always; Personal only with --personal / --track."
        )
    )
    parser.add_argument(
        "--track",
        choices=("demo", "personal", "both"),
        default=None,
        help="Which release track to smoke (default: demo).",
    )
    parser.add_argument(
        "--personal",
        action="store_true",
        help="Include on-demand Personal track checks (same as --track both).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root (default: auto-detected).",
    )
    args = parser.parse_args(argv)

    env_personal = os.environ.get("RELEASE_SMOKE_PERSONAL", "").strip() in {
        "1",
        "true",
        "True",
        "yes",
        "YES",
    }
    if args.track == "personal":
        include_personal = True
        # Personal-only still runs demo packaging/version gates that Personal shares.
    elif args.track == "both" or args.personal or env_personal:
        include_personal = True
    else:
        include_personal = False

    root = args.root.resolve()
    if not (root / "anti_ai_hacker").is_dir():
        print(f"error: not a repo root: {root}", file=sys.stderr)
        return 2

    report = run_smoke(root=root, include_personal=include_personal)
    _write_step_summary(report)
    sys.stdout.write(report.format_markdown())
    for r in report.results:
        mark = "OK" if r.ok else "FAIL"
        print(f"[{mark}] {r.name}: {r.detail}", file=sys.stderr)
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
