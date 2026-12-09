"""Build benign canary fixtures that match live-signature marker shapes.

Safety boundary
---------------
All outputs are **non-functional** local fixtures: mock process command lines,
mock file-snapshot paths, and synthetic network finding objects. Nothing here
binds sockets, downloads payloads, or connects to C2 hosts. Malicious-looking
hostnames appear only as inert substrings inside fixture strings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from anti_ai_hacker.ui.live_monitor import LiveFinding
from anti_ai_hacker.ui.live_signatures import (
    LiveSignatureSet,
    clear_live_signature_cache,
    default_live_signatures,
)

# Stable, intentional canary ids — not live attack traffic.
SIM_CANARY_TAG = "AAH_SIM_ATTACK_CANARY"


@dataclass(frozen=True)
class SimAttackBatch:
    """Labeled synthetic host-signal fixtures for LiveThreatMonitor inject."""

    name: str
    process_commands: list[str]
    file_snapshot: dict[str, float]
    network_findings: list[LiveFinding]
    expected_categories: frozenset[str]
    pack_ids: tuple[str, ...] = ()
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "safety": "synthetic canary markers only; no live exploits",
            "sim_tag": SIM_CANARY_TAG,
            "pack_ids": list(self.pack_ids),
            "process_commands": list(self.process_commands),
            "file_snapshot": dict(self.file_snapshot),
            "network_findings": [
                {
                    "category": f.category,
                    "detail": f.detail,
                    "source": f.source,
                }
                for f in self.network_findings
            ],
            "expected_categories": sorted(self.expected_categories),
            "notes": list(self.notes),
        }


def _pick(seq: tuple[str, ...] | list[str], *indices: int) -> list[str]:
    if not seq:
        return []
    out: list[str] = []
    for idx in indices:
        out.append(seq[idx % len(seq)])
    # Preserve order, drop dupes.
    seen: set[str] = set()
    unique: list[str] = []
    for item in out:
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def build_canary_batch(
    signatures: LiveSignatureSet | None = None,
    *,
    refresh: bool = False,
) -> SimAttackBatch:
    """Assemble a small fixture set from currently loaded live signature packs."""
    if refresh:
        clear_live_signature_cache()
    sigs = signatures or default_live_signatures()

    process_cmds: list[str] = [
        # Benign noise — must not alone drive detections.
        "notepad.exe",
        "/usr/bin/bash",
    ]

    # Malicious-agent process name as a local cmdline fixture only.
    for marker in _pick(sigs.process_malicious_agent, 0, 1):
        process_cmds.append(
            f"/tmp/{SIM_CANARY_TAG.lower()}/{marker} --dry-run "
            f"fixture={SIM_CANARY_TAG}"
        )

    # Shadow-AI inventory process (distinct severity path).
    for marker in _pick(sigs.process_inventory, 0):
        process_cmds.append(f"{marker} serve --sim-canary {SIM_CANARY_TAG}")

    # User-agent / cmdline canary markers (substring match in process scan).
    for ua in _pick(sigs.user_agent_markers, 0, 2):
        process_cmds.append(
            f'curl -A "{ua}" http://127.0.0.1/aah-sim-attack-canary'
        )
    for canary in _pick(sigs.cmdline_canary_markers, 0, 1):
        process_cmds.append(
            f"python -c \"print('{canary}')  # {SIM_CANARY_TAG}\""
        )

    # Host marker as inert cmdline substring — never a real connection target.
    for host in _pick(sigs.hosts_malicious_agent, 0):
        process_cmds.append(
            f"echo ref={host} tag={SIM_CANARY_TAG}  # fixture host string only"
        )

    # File IOC names under a fake sensitive watch path (snapshot map only).
    file_snapshot: dict[str, float] = {}
    mtime = 1_700_000_000.0
    for name in _pick(sigs.file_name_markers, 0, 1):
        path = f"/tmp/{SIM_CANARY_TAG.lower()}/sensitive/{name}"
        file_snapshot[path] = mtime
        mtime += 1.0
    for prefix in _pick(sigs.file_prefix_markers, 0):
        path = f"/tmp/{SIM_CANARY_TAG.lower()}/sensitive/{prefix}sim_probe.txt"
        file_snapshot[path] = mtime
        mtime += 1.0

    # Ports: emit LiveFinding objects directly (no socket bind / netstat).
    network_findings: list[LiveFinding] = []
    ports = sorted(sigs.ports_ai)
    if ports:
        port = ports[0]
        network_findings.append(
            LiveFinding(
                category="network",
                detail=(
                    f"sim canary: listening on AI-tooling port {port} "
                    f"({SIM_CANARY_TAG}; fixture only, no bind)"
                ),
                source=str(port),
            )
        )

    notes = [
        "Fixtures derive markers from offline live_signatures packs.",
        "Inject via LiveThreatMonitor process_lister / file_snapshotter / "
        "network_scanner hooks — same path as unit tests.",
        "No Daybreak Red Team access required to run this harness.",
    ]

    return SimAttackBatch(
        name="live_signature_canary_v1",
        process_commands=process_cmds,
        file_snapshot=file_snapshot,
        network_findings=network_findings,
        expected_categories=frozenset({"process", "file", "network"}),
        pack_ids=sigs.pack_ids,
        notes=notes,
    )
