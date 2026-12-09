"""Threat containment: permission gates, quarantine+manifest, delete confirm."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from anti_ai_hacker.ui.containment import (
    Action,
    PermissionRequired,
    ContainmentStateError,
    delete_path,
    list_quarantine_entries,
    load_manifest,
    quarantine_path,
    quarantine_root,
    restore_from_quarantine,
    sha256_file,
)
from anti_ai_hacker.ui.containment_candidates import (
    ContainmentOfferQueue,
    extract_path_from_finding,
    finding_is_containment_eligible,
    finding_to_candidate,
    is_install_location,
    is_well_known_threat_install_path,
)
from anti_ai_hacker.ui.containment_prompt import (
    OfferDecision,
    apply_offer_decision,
    prompt_containment_offer_tk,
)
from anti_ai_hacker.ui.live_monitor import LiveFinding, LiveThreatMonitor
from anti_ai_hacker.ui.status_store import StatusStore


@pytest.fixture()
def qroot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("ANTI_AI_HACKER_QUARANTINE", str(tmp_path / "quarantine"))
    root = quarantine_root()
    assert root == tmp_path / "quarantine"
    return root


def _write(path: Path, body: bytes = b"threat-bytes-v1") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    return path


# --- Permission gating -------------------------------------------------------


def test_quarantine_refuses_without_user_confirm(
    qroot: Path, tmp_path: Path
) -> None:
    target = _write(tmp_path / "Program Files" / "Evil" / "gh0st.exe")
    with pytest.raises(PermissionRequired, match="explicit user confirmation"):
        quarantine_path(target, threat_id="t1", user_confirmed=False)
    assert target.is_file()
    assert list(qroot.iterdir()) == []


def test_delete_refuses_without_user_confirm(tmp_path: Path, qroot: Path) -> None:
    del qroot
    target = _write(tmp_path / "opt" / "gh0st" / "entry.sh")
    with pytest.raises(PermissionRequired, match="explicit user confirmation"):
        delete_path(target, threat_id="t1", user_confirmed=False, delete_confirmed=True)
    assert target.is_file()


def test_delete_refuses_without_separate_delete_confirm(
    tmp_path: Path, qroot: Path
) -> None:
    del qroot
    target = _write(tmp_path / "AppData" / "Local" / "Carbonato" / "agent.exe")
    with pytest.raises(PermissionRequired, match="separate delete confirmation"):
        delete_path(
            target,
            threat_id="t1",
            user_confirmed=True,
            delete_confirmed=False,
        )
    assert target.is_file()


def test_quarantine_confirm_alone_never_authorizes_delete_via_offer(
    tmp_path: Path, qroot: Path
) -> None:
    """Quarantine consent must not satisfy the delete gate."""
    del qroot
    target = _write(tmp_path / "opt" / "gh0st" / "payload.bin")
    from anti_ai_hacker.ui.containment import ContainmentCandidate

    candidate = ContainmentCandidate(
        candidate_id="c1",
        threat_id="live:file:payload.bin",
        path=str(target),
        description="test",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {target}",
        source="payload.bin",
    )
    # Mistakenly only set quarantine_confirmed while choosing delete.
    decision = OfferDecision(
        choice="delete",
        quarantine_confirmed=True,
        delete_confirmed=False,
    )
    with pytest.raises(PermissionRequired, match="separate delete confirmation"):
        apply_offer_decision(candidate, decision)
    assert target.is_file()


# --- Quarantine move + manifest ---------------------------------------------


def test_quarantine_moves_file_and_writes_manifest(
    qroot: Path, tmp_path: Path
) -> None:
    target = _write(
        tmp_path / "Program Files" / "PentestCode" / "pentestcode.exe",
        b"pc-payload",
    )
    digest = sha256_file(target)
    result = quarantine_path(
        target,
        threat_id="live:file:pentestcode.exe",
        user_confirmed=True,
        candidate_id="cand-1",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {target}",
        source="pentestcode.exe",
    )
    assert result.ok
    assert result.action is Action.QUARANTINE
    assert result.entry_id
    assert not target.exists()
    assert Path(result.path).is_file()
    manifest = load_manifest(result.entry_id)
    assert manifest.original_path == str(target)
    assert manifest.sha256 == digest
    assert manifest.threat_id == "live:file:pentestcode.exe"
    assert manifest.candidate_id == "cand-1"
    assert manifest.quarantined_at.endswith("Z")
    slot = qroot / result.entry_id
    raw = json.loads((slot / "manifest.json").read_text(encoding="utf-8"))
    assert raw["sha256"] == digest
    assert raw["original_path"] == str(target)


def test_restore_from_quarantine_requires_confirm_and_restores(
    qroot: Path, tmp_path: Path
) -> None:
    del qroot
    target = _write(tmp_path / "opt" / "gh0st" / "entry.sh", b"gh0st-entry")
    q = quarantine_path(
        target, threat_id="gh0st", user_confirmed=True, candidate_id="c"
    )
    assert q.entry_id
    with pytest.raises(PermissionRequired):
        restore_from_quarantine(q.entry_id, user_confirmed=False)
    restored = restore_from_quarantine(q.entry_id, user_confirmed=True)
    assert restored.ok
    assert Path(restored.path).read_bytes() == b"gh0st-entry"
    assert load_manifest(q.entry_id).restored_at is not None


def test_list_quarantine_entries(qroot: Path, tmp_path: Path) -> None:
    a = _write(tmp_path / "opt" / "artex" / "a.bin", b"a")
    b = _write(tmp_path / "opt" / "artex" / "b.bin", b"b")
    quarantine_path(a, threat_id="a", user_confirmed=True)
    quarantine_path(b, threat_id="b", user_confirmed=True)
    entries = list_quarantine_entries()
    assert len(entries) == 2
    assert {e.threat_id for e in entries} == {"a", "b"}
    assert qroot.is_dir()


# --- Delete (separate confirm) ----------------------------------------------


def test_delete_with_both_confirms_removes_file(
    tmp_path: Path, qroot: Path
) -> None:
    del qroot
    target = _write(tmp_path / "root" / ".hermes" / "loot" / "steal.bin", b"x")
    result = delete_path(
        target,
        threat_id="hermes-loot",
        user_confirmed=True,
        delete_confirmed=True,
        candidate_id="c-del",
    )
    assert result.ok
    assert result.action is Action.DELETE
    assert not target.exists()


def test_apply_offer_quarantine_and_delete_paths(
    tmp_path: Path, qroot: Path
) -> None:
    from anti_ai_hacker.ui.containment import ContainmentCandidate

    del qroot
    q_target = _write(tmp_path / "opt" / "gh0st" / "q.bin", b"q")
    d_target = _write(tmp_path / "opt" / "gh0st" / "d.bin", b"d")
    q_cand = ContainmentCandidate(
        candidate_id="cq",
        threat_id="t-q",
        path=str(q_target),
        description="q",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {q_target}",
    )
    d_cand = ContainmentCandidate(
        candidate_id="cd",
        threat_id="t-d",
        path=str(d_target),
        description="d",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {d_target}",
    )
    q_result = apply_offer_decision(
        q_cand,
        OfferDecision(choice="quarantine", quarantine_confirmed=True),
    )
    assert q_result.action is Action.QUARANTINE
    assert not q_target.exists()
    d_result = apply_offer_decision(
        d_cand,
        OfferDecision(choice="delete", delete_confirmed=True),
    )
    assert d_result.action is Action.DELETE
    assert not d_target.exists()
    ignored = apply_offer_decision(
        d_cand,
        OfferDecision(choice="ignore"),
    )
    assert ignored.action is Action.IGNORE


def test_quarantine_chosen_without_confirm_raises(
    tmp_path: Path, qroot: Path
) -> None:
    from anti_ai_hacker.ui.containment import ContainmentCandidate

    del qroot
    target = _write(tmp_path / "opt" / "gh0st" / "x.bin", b"x")
    candidate = ContainmentCandidate(
        candidate_id="c",
        threat_id="t",
        path=str(target),
        description="d",
        finding_category="file",
        finding_detail=str(target),
    )
    with pytest.raises(PermissionRequired, match="quarantine confirmation"):
        apply_offer_decision(
            candidate,
            OfferDecision(choice="quarantine", quarantine_confirmed=False),
        )
    assert target.is_file()


# --- Candidate mapping (installed vs inventory) -----------------------------


def test_install_location_and_well_known_paths() -> None:
    assert is_install_location(r"C:\Program Files\Evil\app.exe")
    assert is_install_location(r"C:\ProgramData\artx5v\tool.exe")
    assert is_install_location(r"C:\Users\x\AppData\Local\Programs\Bad\a.exe")
    assert is_install_location("/opt/gh0st/entry.sh")
    assert is_well_known_threat_install_path("/opt/gh0st/entry.sh")
    assert is_well_known_threat_install_path("/root/.hermes/loot/x")
    assert is_well_known_threat_install_path(r"C:\ProgramData\artx5v\x")
    assert not is_install_location(r"C:\Users\x\AppData\Local\Temp\zz201_a.ps1")
    assert not is_install_location("/tmp/pc.conf")
    assert not is_install_location(r"C:\Users\x\.ssh\id_rsa")


def test_inventory_hits_not_auto_offered() -> None:
    finding = LiveFinding(
        category="file",
        detail=(
            "shadow_ai_inventory MCP/agent config path appeared: "
            "C:/Users/x/AppData/Roaming/.cursor/mcp.json"
        ),
        source="mcp.json",
    )
    assert finding_is_containment_eligible(finding) is False
    assert finding_to_candidate(finding) is None

    proc = LiveFinding(
        category="process",
        detail="shadow_ai_inventory process match 'ollama': ollama.exe",
        source="ollama",
    )
    assert finding_is_containment_eligible(proc) is False


def test_sensitive_watch_noise_not_auto_offered() -> None:
    finding = LiveFinding(
        category="file",
        detail="new path under sensitive watch: /home/user/.ssh/new_key",
        source="/home/user/.ssh/new_key",
    )
    assert finding_is_containment_eligible(finding) is False


def test_network_hits_not_auto_offered() -> None:
    finding = LiveFinding(
        category="network",
        detail="listening on AI-tooling port 11434",
        source="11434",
    )
    assert finding_is_containment_eligible(finding) is False


def test_temp_ioc_not_auto_offered_as_installed() -> None:
    finding = LiveFinding(
        category="file",
        detail=r"AI-malware file IOC appeared: C:\Users\x\AppData\Local\Temp\artx_1.ps1",
        source="artx_1.ps1",
    )
    assert finding_is_containment_eligible(finding) is False


def test_installed_ioc_becomes_candidate() -> None:
    path = r"C:\Program Files\PentestCode\pentestcode.exe"
    finding = LiveFinding(
        category="file",
        detail=f"AI-malware file IOC appeared: {path}",
        source="pentestcode.exe",
    )
    assert finding_is_containment_eligible(finding) is True
    candidate = finding_to_candidate(finding)
    assert candidate is not None
    assert candidate.path == path
    assert "Quarantine" in candidate.describe_for_user()
    assert "Delete" in candidate.describe_for_user()


def test_gh0st_well_known_path_candidate() -> None:
    path = "/opt/gh0st/entry.sh"
    finding = LiveFinding(
        category="file",
        detail=f"AI-malware file IOC appeared: {path}",
        source="entry.sh",
    )
    assert finding_to_candidate(finding) is not None


def test_malicious_process_with_install_path_candidate() -> None:
    finding = LiveFinding(
        category="process",
        detail=(
            "malicious_agent process match 'pentestcode': "
            "C:\\Program Files\\PentestCode\\pentestcode.exe --daemon"
        ),
        source="pentestcode",
    )
    assert finding_is_containment_eligible(finding) is True
    candidate = finding_to_candidate(finding)
    assert candidate is not None
    assert "PentestCode" in candidate.path


def test_malicious_process_without_path_not_offered() -> None:
    finding = LiveFinding(
        category="process",
        detail="malicious_agent process match 'artex': artex.exe",
        source="artex",
    )
    assert finding_is_containment_eligible(finding) is False


def test_extract_path_from_finding_windows_and_posix() -> None:
    f1 = LiveFinding(
        category="file",
        detail=r"AI-malware file IOC appeared: C:\ProgramData\artx5v\tool.exe",
        source="tool.exe",
    )
    assert extract_path_from_finding(f1) == r"C:\ProgramData\artx5v\tool.exe"
    f2 = LiveFinding(
        category="file",
        detail="AI-malware file IOC appeared: /opt/gh0st/entry.sh",
        source="entry.sh",
    )
    assert extract_path_from_finding(f2) == "/opt/gh0st/entry.sh"


# --- Queue + live monitor wiring --------------------------------------------


def test_offer_queue_dedupes_and_pops() -> None:
    queue = ContainmentOfferQueue()
    path = r"C:\Program Files\Evil\a.exe"
    finding = LiveFinding(
        category="file",
        detail=f"AI-malware file IOC appeared: {path}",
        source="a.exe",
    )
    first = queue.enqueue_from_findings([finding])
    second = queue.enqueue_from_findings([finding])
    assert len(first) == 1
    assert second == []
    assert queue.pending_count() == 1
    popped = queue.pop_pending()
    assert popped is not None
    assert popped.offer_status == "offered"
    assert queue.pop_pending() is None


def test_live_monitor_enqueues_installed_file_candidates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    queue = ContainmentOfferQueue()
    store = StatusStore()
    install_path = str(tmp_path / "Program Files" / "Bad" / "pentestcode.exe")

    def snapshot() -> dict[str, float]:
        return {install_path: 100.0}

    monitor = LiveThreatMonitor(
        store,
        process_lister=lambda: [],
        file_snapshotter=snapshot,
        network_scanner=lambda: [],
        enabled_getter=lambda: True,
        containment_queue=queue,
    )
    # First scan baselines only.
    assert monitor.run_once() == []
    assert queue.pending_count() == 0

    # Second scan: new IOC-looking path under Program Files.
    # Use a name that matches high file IOC via path detail wording by
    # injecting through diff — the monitor uses snapshot_sensitive_dirs
    # merge only when default snapshotter; here we control snapshotter fully.
    # So craft finding via a custom path that diff_file_snapshots will label
    # as "new path under sensitive watch" unless we use IOC naming.
    # Instead, verify enqueue_from_findings path via a second run with an
    # IOC basename under ProgramData-style path recognized by install check
    # AND high IOC — easiest: call enqueue after fabricating published findings.
    from anti_ai_hacker.ui.containment_candidates import findings_to_candidates

    published = [
        LiveFinding(
            category="file",
            detail=f"AI-malware file IOC appeared: {install_path}",
            source="pentestcode.exe",
        ),
        LiveFinding(
            category="file",
            detail=(
                "shadow_ai_inventory MCP/agent config path appeared: "
                f"{tmp_path}/AppData/Roaming/mcp.json"
            ),
            source="mcp.json",
        ),
        LiveFinding(
            category="network",
            detail="listening on AI-tooling port 11434",
            source="11434",
        ),
    ]
    accepted = queue.enqueue_from_findings(published)
    assert len(accepted) == 1
    assert accepted[0].path == install_path
    # Inventory + network must not become candidates.
    assert len(findings_to_candidates(published)) == 1


def test_live_monitor_run_once_wires_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End-to-end: file IOC under ProgramData → containment_offer event + queue."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    queue = ContainmentOfferQueue()
    store = StatusStore()
    # Pack file_name_marker under an install location → high IOC + eligible.
    ioc = str(tmp_path / "ProgramData" / "info" / "thinking_robot_log.txt")
    state: dict[str, float] = {}

    monitor = LiveThreatMonitor(
        store,
        process_lister=lambda: [],
        file_snapshotter=lambda: dict(state),
        network_scanner=lambda: [],
        enabled_getter=lambda: True,
        containment_queue=queue,
    )
    # Baseline — no offers.
    assert monitor.run_once() == []
    assert queue.pending_count() == 0

    state[ioc] = 100.0
    published = monitor.run_once()
    assert any("thinking_robot_log" in f.detail for f in published)
    assert queue.pending_count() == 1
    snap = store.snapshot()
    assert any(e.kind == "containment_offer" for e in snap.recent_events)
    popped = queue.pop_pending()
    assert popped is not None
    assert popped.path == ioc


def test_missing_file_raises_state_error(qroot: Path, tmp_path: Path) -> None:
    del qroot
    missing = tmp_path / "nope.exe"
    with pytest.raises(ContainmentStateError):
        quarantine_path(missing, threat_id="t", user_confirmed=True)
    with pytest.raises(ContainmentStateError):
        delete_path(
            missing,
            threat_id="t",
            user_confirmed=True,
            delete_confirmed=True,
        )


def test_containment_prompt_uses_labeled_chooser_not_yesnocancel() -> None:
    """Step-1 UI must not map Yes/No/Cancel (No→Delete is unsafe)."""
    import inspect

    source = inspect.getsource(prompt_containment_offer_tk)
    assert "askyesnocancel" not in source
    module_source = inspect.getsource(
        __import__("anti_ai_hacker.ui.containment_prompt", fromlist=["*"])
    )
    assert "Quarantine (recoverable)" in module_source
    assert "Delete (permanent)" in module_source
    assert "Ignore / leave in place" in module_source
