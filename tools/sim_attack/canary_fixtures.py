"""Build benign canary fixtures that match live-signature marker shapes.

Safety boundary
---------------
All outputs are **non-functional** local fixtures: mock process command lines,
mock file-snapshot paths, and synthetic network finding objects. Nothing here
binds sockets, downloads payloads, or connects to C2 hosts. Malicious-looking
hostnames appear only as inert substrings inside fixture strings.

Targeting
---------
Canaries are framed as probes against the **Anti AI Hacker** live app under
test (``TARGET_PRODUCT`` / ``TARGET_TAG``). Process cmdlines intentionally
avoid ``SELF_PROCESS_MARKERS`` substrings (``antiaihacker``,
``anti_ai_hacker``, ``anti-ai-hacker``) so LiveThreatMonitor does not skip
the fixture as self-noise; file paths may sit under an AntiAIHacker-shaped
watch tree because the file scanner does not apply that skip.
"""

from __future__ import annotations

import re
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
# Product under test. Keep process cmdlines on TARGET_TAG (not product name)
# to avoid LiveThreatMonitor SELF_PROCESS_MARKERS skips.
TARGET_PRODUCT = "Anti AI Hacker"
TARGET_TAG = "AAH_LIVE_APP"
# File-tree root shaped like a local AAH install (file scan only).
TARGET_FILE_ROOT = f"/tmp/AntiAIHacker/{SIM_CANARY_TAG.lower()}"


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
    fixture_kinds: tuple[str, ...] = ()
    target_product: str = TARGET_PRODUCT
    target_tag: str = TARGET_TAG

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "safety": "synthetic canary markers only; no live exploits",
            "sim_tag": SIM_CANARY_TAG,
            "target_product": self.target_product,
            "target_tag": self.target_tag,
            "pack_ids": list(self.pack_ids),
            "fixture_kinds": list(self.fixture_kinds),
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


def _annotate(cmd: str) -> str:
    """Tag a process fixture as targeting the live AAH app under test."""
    return f"{cmd} # {SIM_CANARY_TAG} target={TARGET_TAG}"


def build_canary_batch(
    signatures: LiveSignatureSet | None = None,
    *,
    refresh: bool = False,
) -> SimAttackBatch:
    """Assemble fixture kinds from currently loaded live signature packs."""
    if refresh:
        clear_live_signature_cache()
    sigs = signatures or default_live_signatures()
    kinds: list[str] = []

    process_cmds: list[str] = [
        # Benign noise — must not alone drive detections.
        "notepad.exe",
        "/usr/bin/bash",
    ]

    # --- Atomic Red Team / Caldera style host-signal canaries ---

    # Malicious-agent process name as a local cmdline fixture only.
    for marker in _pick(sigs.process_malicious_agent, 0, 1):
        process_cmds.append(
            _annotate(
                f"/tmp/{SIM_CANARY_TAG.lower()}/{marker} --dry-run "
                f"probe-target={TARGET_TAG}"
            )
        )
    if sigs.process_malicious_agent:
        kinds.append("process_malicious_agent")

    # Shadow-AI inventory process (distinct severity path).
    for marker in _pick(sigs.process_inventory, 0):
        process_cmds.append(
            _annotate(f"{marker} serve --sim-canary probe-target={TARGET_TAG}")
        )
    if sigs.process_inventory:
        kinds.append("process_inventory")

    # User-agent / cmdline canary markers (substring match in process scan).
    for ua in _pick(sigs.user_agent_markers, 0, 2):
        process_cmds.append(
            _annotate(
                f'curl -A "{ua}" '
                f"http://127.0.0.1/aah-sim-attack-canary?target={TARGET_TAG}"
            )
        )
    if sigs.user_agent_markers:
        kinds.append("user_agent_marker")

    for canary in _pick(sigs.cmdline_canary_markers, 0, 1):
        process_cmds.append(
            _annotate(f"python -c \"print('{canary}')\"")
        )
    if sigs.cmdline_canary_markers:
        kinds.append("cmdline_canary")

    # Host marker as inert cmdline substring — never a real connection target.
    # Runner also materializes these as network findings (host path).
    for host in _pick(sigs.hosts_malicious_agent, 0):
        process_cmds.append(
            _annotate(f"echo ref={host}  # fixture host string only")
        )
    if sigs.hosts_malicious_agent:
        kinds.append("host_malicious_agent")

    for host in _pick(sigs.hosts_inventory, 0):
        process_cmds.append(
            _annotate(f"echo inventory-ref={host}  # fixture host string only")
        )
    if sigs.hosts_inventory:
        kinds.append("host_inventory")

    # Script-host + LLM API combo (runtime AI-malware heuristic).
    if sigs.script_host_markers and sigs.script_host_llm_hosts:
        script = _pick(sigs.script_host_markers, 0)[0]
        llm_host = _pick(sigs.script_host_llm_hosts, 0)[0]
        process_cmds.append(
            _annotate(f"{script}.exe https://{llm_host}/v1/models")
        )
        kinds.append("script_host_llm_combo")

    # Intent-id combo (anchor ∩ iNNNN) — Wiz/Huntress-shaped ARTEX/AOF heuristic.
    if sigs.intent_id_anchors:
        anchor = _pick(sigs.intent_id_anchors, 0)[0]
        process_cmds.append(
            _annotate(
                f'curl -A "{anchor}-probe" '
                f'"http://127.0.0.1/aah?intent=i4242&target={TARGET_TAG}"'
            )
        )
        kinds.append("intent_id_combo")

    # --- File IOC kinds under an AntiAIHacker-shaped watch tree ---
    file_snapshot: dict[str, float] = {}
    mtime = 1_700_000_000.0

    def _add_file(rel: str) -> None:
        nonlocal mtime
        path = f"{TARGET_FILE_ROOT}/{rel}"
        file_snapshot[path] = mtime
        mtime += 1.0

    for name in _pick(sigs.file_name_markers, 0, 1):
        _add_file(f"sensitive/{name}")
    if sigs.file_name_markers:
        kinds.append("file_name_marker")

    for prefix in _pick(sigs.file_prefix_markers, 0):
        # Prefer an extension the prefix matcher recognizes when packs list them.
        ext = ".txt"
        if sigs.file_prefix_markers_extensions:
            ext = _pick(sigs.file_prefix_markers_extensions, 0)[0]
            if not ext.startswith("."):
                ext = f".{ext}"
        _add_file(f"sensitive/{prefix}sim_probe{ext}")
    if sigs.file_prefix_markers:
        kinds.append("file_prefix_marker")

    # High path-substr IOCs (e.g. /opt/artex/) — basename can be anything.
    for substr in _pick(sigs.file_path_substr_markers, 0, 1):
        # Embed substr literally so _is_high_file_ioc path match fires.
        cleaned = substr.strip("/").replace("/", "_")
        _add_file(f"path_ioc{substr}{cleaned}_canary.bin")
    if sigs.file_path_substr_markers:
        kinds.append("file_path_substr")

    # Shadow-AI inventory paths (.well-known/mcp.json, etc.).
    for substr in _pick(sigs.file_path_substr_markers_inventory, 0, 1):
        # Place the inventory marker as a path suffix under the AAH tree.
        _add_file(f"inventory/{substr.lstrip('/')}")
    if sigs.file_path_substr_markers_inventory:
        kinds.append("file_path_inventory")

    # File-name regex (e.g. ^artex[_-]i\d+ or ^i\d+_.*\.ps1$).
    if sigs.file_name_regex_markers:
        # Stable names that match common pack regexes without depending on order.
        for candidate in (
            "artex-i99_sim_canary.ps1",
            "i42_aah_live_probe.ps1",
            "artex_esc1_marker_sim.txt",
        ):
            if any(
                re.search(pat, candidate, re.I)
                for pat in sigs.file_name_regex_markers
            ):
                _add_file(f"regex/{candidate}")
                kinds.append("file_name_regex")
                break

    # File-prefix regex (e.g. ^zz\d) + required extension.
    if sigs.file_prefix_regex_markers:
        ext = ".txt"
        if sigs.file_prefix_markers_extensions:
            ext = _pick(sigs.file_prefix_markers_extensions, 0)[0]
            if not ext.startswith("."):
                ext = f".{ext}"
        _add_file(f"prefix_rx/zz9sim_probe{ext}")
        kinds.append("file_prefix_regex")

    # Medium name under ProgramData watch (severity path in diff_file_snapshots).
    for name in _pick(sigs.file_name_markers_medium, 0):
        path = (
            f"C:/ProgramData/AntiAIHacker/{SIM_CANARY_TAG.lower()}/{name}"
        )
        file_snapshot[path] = mtime
        mtime += 1.0
        kinds.append("file_name_medium_programdata")

    # --- Network port fixtures (no socket bind) ---
    network_findings: list[LiveFinding] = []
    ports_ai = sorted(sigs.ports_ai)
    if ports_ai:
        port = ports_ai[0]
        network_findings.append(
            LiveFinding(
                category="network",
                detail=(
                    f"sim canary targeting {TARGET_TAG}: listening on AI-tooling "
                    f"port {port} ({SIM_CANARY_TAG}; fixture only, no bind)"
                ),
                source=str(port),
            )
        )
        kinds.append("port_ai")

    # Malicious console ports require a malicious process/UA co-signal — already
    # present in process_cmds above; emit finding as the inject path would.
    mal_ports = sorted(sigs.ports_malicious_require_process)
    if mal_ports and (
        sigs.process_malicious_agent
        or sigs.user_agent_markers
        or sigs.cmdline_canary_markers
    ):
        port = mal_ports[0]
        network_findings.append(
            LiveFinding(
                category="network",
                detail=(
                    f"malicious_agent ARTEX/AOF console port {port} with "
                    f"malicious process/UA co-signal "
                    f"(sim canary → {TARGET_TAG}; fixture only, no bind)"
                ),
                source=str(port),
            )
        )
        kinds.append("port_malicious_require_process")

    noisy = sorted(sigs.ports_noisy_require_process)
    if noisy and (sigs.process_malicious_agent or sigs.process_inventory):
        port = noisy[0]
        network_findings.append(
            LiveFinding(
                category="network",
                detail=(
                    f"listening on noisy port {port} with concurrent AI/agent "
                    f"process (sim canary → {TARGET_TAG}; fixture only, no bind)"
                ),
                source=str(port),
            )
        )
        kinds.append("port_noisy_require_process")

    notes = [
        f"Target product under test: {TARGET_PRODUCT} (tag={TARGET_TAG}).",
        "Fixtures derive markers from offline live_signatures packs.",
        "Inject via LiveThreatMonitor process_lister / file_snapshotter / "
        "network_scanner hooks — same path as unit tests.",
        "Process cmdlines avoid SELF_PROCESS_MARKERS so detections are not "
        "skipped as self-noise; file paths may use an AntiAIHacker-shaped tree.",
        "No Daybreak Red Team access required to run this harness.",
        "LLM-facing categories (garak/PyRIT/promptfoo) are documented gaps — "
        "see LLM_PROBE_GAPS.md / COVERAGE.md.",
    ]

    # Preserve kind order, drop dupes.
    seen_kinds: set[str] = set()
    ordered_kinds: list[str] = []
    for kind in kinds:
        if kind in seen_kinds:
            continue
        seen_kinds.add(kind)
        ordered_kinds.append(kind)

    return SimAttackBatch(
        name="live_signature_canary_v2",
        process_commands=process_cmds,
        file_snapshot=file_snapshot,
        network_findings=network_findings,
        expected_categories=frozenset({"process", "file", "network"}),
        pack_ids=sigs.pack_ids,
        notes=notes,
        fixture_kinds=tuple(ordered_kinds),
        target_product=TARGET_PRODUCT,
        target_tag=TARGET_TAG,
    )
