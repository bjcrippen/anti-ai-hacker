"""Feed synthetic canaries into LiveThreatMonitor inject hooks."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from anti_ai_hacker.ui.live_monitor import LiveFinding, LiveThreatMonitor
from anti_ai_hacker.ui.live_signatures import LiveSignatureSet, default_live_signatures
from anti_ai_hacker.ui.status_store import StatusStore

from tools.sim_attack.canary_fixtures import SimAttackBatch, build_canary_batch


@dataclass(frozen=True)
class SimAttackResult:
    """Outcome of one harness run against LiveThreatMonitor."""

    batch_name: str
    pack_ids: tuple[str, ...]
    findings: list[LiveFinding]
    hits_by_category: dict[str, int]
    live_hit_count: int
    ok: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "batch": self.batch_name,
            "pack_ids": list(self.pack_ids),
            "ok": self.ok,
            "live_hit_count": self.live_hit_count,
            "hits_by_category": dict(self.hits_by_category),
            "findings": [
                {
                    "category": f.category,
                    "detail": f.detail,
                    "source": f.source,
                }
                for f in self.findings
            ],
            "safety": "synthetic canary markers only",
        }


def host_findings_from_commands(
    commands: list[str],
    signatures: LiveSignatureSet,
) -> list[LiveFinding]:
    """Mirror LiveThreatMonitor host-ref network path without live netstat.

    Keeps the harness deterministic (no real LISTEN scrape) while still
    exercising malicious/inventory host substring detections.
    """
    findings: list[LiveFinding] = []
    seen_hosts: set[str] = set()
    for cmd in commands:
        lowered = cmd.lower()
        for host in (*signatures.hosts_malicious_agent, *signatures.hosts_inventory):
            if host not in lowered:
                continue
            if host in seen_hosts:
                break
            seen_hosts.add(host)
            severity = signatures.host_severity(host)
            findings.append(
                LiveFinding(
                    category="network",
                    detail=(
                        f"process cmdline references {severity} host {host}"
                    ),
                    source=host,
                )
            )
            break
    return findings


def run_sim_attack(
    batch: SimAttackBatch | None = None,
    *,
    signatures: LiveSignatureSet | None = None,
    store: StatusStore | None = None,
) -> SimAttackResult:
    """
    One-shot inject → detect loop.

    Uses the same ``process_lister`` / ``file_snapshotter`` / ``network_scanner``
    hooks exercised by ``tests/test_live_monitor.py``. Does not touch the real
    host process table or bind ports.
    """
    sigs = signatures or default_live_signatures()
    batch = batch or build_canary_batch(sigs)
    status = store or StatusStore()
    status.set_live_enabled(True)

    # Baseline empty snapshot so the next poll treats canary paths as "new".
    snapshots = iter([{}, dict(batch.file_snapshot)])

    network_payload = list(batch.network_findings) + host_findings_from_commands(
        batch.process_commands, sigs
    )

    monitor = LiveThreatMonitor(
        status,
        process_lister=lambda: list(batch.process_commands),
        file_snapshotter=lambda: next(snapshots),
        network_scanner=lambda: list(network_payload),
        enabled_getter=lambda: True,
        signatures=sigs,
    )

    # First pass publishes process/network canaries and baselines file mtimes;
    # second pass publishes new-path file IOC findings.
    published: list[LiveFinding] = []
    published.extend(monitor.run_once())
    published.extend(monitor.run_once())

    snap = status.snapshot()
    hits_by_category = dict(snap.live_hits_by_category)
    # Require at least one finding in each expected category when fixtures
    # were generated for them.
    ok = bool(published) and all(
        hits_by_category.get(cat, 0) >= 1 for cat in batch.expected_categories
    )

    return SimAttackResult(
        batch_name=batch.name,
        pack_ids=batch.pack_ids or sigs.pack_ids,
        findings=list(published),
        hits_by_category=hits_by_category,
        live_hit_count=snap.live_hit_count,
        ok=ok,
    )


def format_human_report(result: SimAttackResult, batch: SimAttackBatch) -> str:
    lines = [
        "Anti AI Hacker — simulated attack harness",
        "Safety: synthetic canary markers only (no live exploits / C2).",
        f"Target: {batch.target_product} (tag={batch.target_tag})",
        f"Batch: {result.batch_name}",
        f"Packs: {', '.join(result.pack_ids)}",
        f"Fixture kinds: {', '.join(batch.fixture_kinds)}",
        f"OK: {result.ok}  live_hit_count={result.live_hit_count}",
        "Hits by category:",
    ]
    for cat in sorted(result.hits_by_category):
        lines.append(f"  {cat}: {result.hits_by_category[cat]}")
    lines.append("Findings:")
    if not result.findings:
        lines.append("  (none)")
    for finding in result.findings:
        lines.append(
            f"  [{finding.category}] {finding.source} — {finding.detail}"
        )
    lines.append("Fixture notes:")
    for note in batch.notes:
        lines.append(f"  - {note}")
    return "\n".join(lines) + "\n"


def dumps_json(result: SimAttackResult, batch: SimAttackBatch) -> str:
    payload = {
        "result": result.as_dict(),
        "fixtures": batch.as_dict(),
    }
    return json.dumps(payload, indent=2) + "\n"
