"""Tests for offline live signature packs."""

from __future__ import annotations

import json
from pathlib import Path

from anti_ai_hacker.bots.dynamic_patterns import known_pattern_ids, load_dynamic_samples
from anti_ai_hacker.ui.live_monitor import (
    diff_file_snapshots,
    scan_network_indicators,
    scan_suspicious_processes,
)
from anti_ai_hacker.ui.live_signatures import (
    clear_live_signature_cache,
    default_live_signatures,
    load_live_signatures,
)


def test_community_pack_loads_and_widens_markers() -> None:
    clear_live_signature_cache()
    sigs = default_live_signatures()
    assert "community_pack_v1" in sigs.pack_ids
    assert "artex_aof_pack_v1" in sigs.pack_ids
    assert "intel_gap_fill_v1" in sigs.pack_ids
    assert "intel_gap_fill_2026_12_09_9am" in sigs.pack_ids
    assert "intel_gap_fill_2026_12_09_noon" in sigs.pack_ids
    assert "intel_gap_fill_2026_12_09_2pm" in sigs.pack_ids
    assert "intel_gap_fill_2026_12_10_2pm" in sigs.pack_ids
    assert "intel_gap_fill_2026_12_11_am" in sigs.pack_ids
    assert "intel_gap_fill_2026_12_11_pm" in sigs.pack_ids
    assert "intel_gap_fill_2026_12_11_2pm" in sigs.pack_ids
    assert "intel_gap_fill_2026_12_12_2pm" in sigs.pack_ids
    assert 4891 in sigs.ports_ai
    assert 8181 in sigs.ports_malicious_require_process
    assert 19000 in sigs.ports_malicious_require_process
    assert 18080 in sigs.ports_malicious_require_process
    assert 16000 in sigs.ports_malicious_require_process
    assert 8889 in sigs.ports_malicious_require_process
    assert "echidnaapi" in sigs.process_malicious_agent
    assert "v8agent" in sigs.process_malicious_agent
    assert "winhost" in sigs.process_malicious_agent
    assert "nemesiis-cve-2026-142748-poc" in sigs.user_agent_markers
    assert "artex-fleet-" in sigs.cmdline_canary_markers
    assert "nemesiis-cmd-begin-" in sigs.cmdline_canary_markers
    assert "@echidna$" in sigs.cmdline_canary_markers
    assert "moltbot.you" in sigs.hosts_malicious_agent
    assert "zz_probe.txt" in sigs.file_name_markers
    assert "nxw3b.aspx" in sigs.file_name_markers
    assert "^o_[a-z0-9]{6}\\.txt$" in sigs.file_name_regex_markers
    assert "darkmoon" in sigs.process_malicious_agent
    assert "darkmoon-mcp" in sigs.process_malicious_agent
    assert "airsuperman" in sigs.process_malicious_agent
    assert "cybersuperman" in sigs.process_malicious_agent
    assert "dm-edge" in sigs.user_agent_markers
    assert "artex-canary-" in sigs.user_agent_markers
    assert "artex-assessment/1.0" in sigs.user_agent_markers
    assert "pterodactylscan" in sigs.user_agent_markers
    assert "c211-gitprobe" in sigs.user_agent_markers
    assert "c211-readonly-fp" in sigs.user_agent_markers
    assert "c211-sweep" in sigs.user_agent_markers
    assert "cloud-bucket-osint" in sigs.user_agent_markers
    assert "edgefinger" in sigs.user_agent_markers
    assert "https-evidence-collector" in sigs.user_agent_markers
    assert "origin-probe-80" in sigs.user_agent_markers
    assert "admin-probe/" in sigs.user_agent_markers
    assert "ak47-http-probe" in sigs.user_agent_markers
    assert "nginx-ssl early hints" in sigs.user_agent_markers
    assert "zzz-nonexistent" in sigs.cmdline_canary_markers
    assert "zzz_nonexistent" in sigs.cmdline_canary_markers
    assert "nobody-i" in sigs.cmdline_canary_markers
    assert "ascit/darkmoon" in sigs.cmdline_canary_markers
    assert "artex_probe_unset" in sigs.cmdline_canary_markers
    assert "zz27556" in sigs.cmdline_canary_markers
    assert "zz27556ok" in sigs.cmdline_canary_markers
    assert "executed_noexfil" in sigs.cmdline_canary_markers
    assert "rce43861" in sigs.cmdline_canary_markers
    assert "artexshell_ok" in sigs.cmdline_canary_markers
    assert "payout console" in sigs.cmdline_canary_markers
    assert "zzz_no_such_user_" in sigs.cmdline_canary_markers
    assert "/opt/darkmoon/" in sigs.file_path_substr_markers
    assert "/tmp/executed_noexfil" in sigs.file_path_substr_markers
    assert "/opt/zammad/.i95r" in sigs.file_path_substr_markers
    assert "/etc/zammad/conf.d/contrib95" in sigs.file_path_substr_markers
    assert "/var/tmp/i95/" in sigs.file_path_substr_markers
    assert "/tmp/zqa/systemd-timesyncd" in sigs.file_path_substr_markers
    assert "darkmoon-proof-" in sigs.file_prefix_markers
    assert "zz27556" in sigs.file_prefix_markers
    assert "artex_p2.aspx" in sigs.file_name_markers
    assert "acrobat_compat.dll" in sigs.file_name_markers
    assert "i95rootsh" in sigs.file_name_markers
    assert "zz_erb_test.txt" in sigs.file_name_markers
    assert "^artex_.+\\.b64$" in sigs.file_name_regex_markers
    assert (
        "^i\\d+_[a-z0-9][\\w.-]*\\.(ps1|txt|json|sh|py|jsp|aspx|php|md|js|log|out)$"
        in sigs.file_name_regex_markers
    )
    assert (
        "^i\\d{4,}[a-z][\\w.-]*\\.(py|sh|jar|out|txt)$"
        in sigs.file_name_regex_markers
    )
    assert 9931 in sigs.ports_ai
    assert 8000 not in sigs.ports_ai  # commodity port → process-gated noisy set
    assert 8000 in sigs.ports_noisy_require_process
    assert 18789 in sigs.ports_ai
    assert 18793 in sigs.ports_ai
    assert 8787 in sigs.ports_malicious_require_process
    assert 8788 in sigs.ports_malicious_require_process
    assert 8878 in sigs.ports_malicious_require_process
    assert 8888 in sigs.ports_malicious_require_process
    assert 5435 in sigs.ports_malicious_require_process
    assert 7444 in sigs.ports_malicious_require_process
    assert "vllm" in sigs.process_inventory
    assert "openclaw" in sigs.process_inventory
    assert "moltbot" in sigs.process_inventory
    assert "clawdbot" in sigs.process_inventory
    assert "artex" in sigs.process_malicious_agent
    assert "cairn" in sigs.process_malicious_agent
    assert "rogue-mcp" in sigs.process_malicious_agent
    assert "pentestcode" in sigs.process_malicious_agent
    assert "redamon" in sigs.process_malicious_agent
    assert "hermeswebui" in sigs.process_malicious_agent
    assert "c2.lazyown.org" in sigs.hosts_malicious_agent
    assert "glot.io" in sigs.hosts_malicious_agent
    assert "socifiapp" in sigs.hosts_malicious_agent
    assert "xcai.pro" in sigs.hosts_malicious_agent
    assert "nginxmysql.com" in sigs.hosts_malicious_agent
    assert "api.openai.com" in sigs.hosts_inventory
    assert "clawd.bot" in sigs.hosts_inventory
    assert "otter.ai" in sigs.hosts_inventory
    # Legitimate APIs must not appear in malicious_agent host set.
    assert "api.openai.com" not in sigs.hosts_malicious_agent
    assert "api.deepseek.com" not in sigs.hosts_malicious_agent
    assert "clawd.bot" not in sigs.hosts_malicious_agent
    assert "api2.cursor.sh" not in sigs.hosts_malicious_agent
    assert "rentry.co" not in sigs.hosts_malicious_agent
    assert "thinking_robot_log.txt" in sigs.file_name_markers
    assert "rogue-mcp.js" in sigs.file_name_markers
    assert "hexstrike.log" in sigs.file_name_markers
    assert "artx_" in sigs.file_prefix_markers
    assert "artex_mcp_" in sigs.file_prefix_markers
    assert "zz" not in sigs.file_prefix_markers  # bare zz removed (FP hygiene)
    assert "zz\\d" in sigs.file_prefix_regex_markers
    assert "^artex[_-]i\\d+" in sigs.file_name_regex_markers
    assert "artex" in sigs.intent_id_anchors
    assert "artex-auth-pentest" in sigs.user_agent_markers
    assert "artex-selfupdate" in sigs.user_agent_markers
    assert "reconprobe/" in sigs.user_agent_markers
    assert "authorized-pentest" in sigs.user_agent_markers
    assert "antifox-enrich" in sigs.user_agent_markers
    assert "antifox-selfupdate" in sigs.user_agent_markers
    assert "artex-judge" in sigs.user_agent_markers
    assert "cyberstrikeai-webshell" in sigs.user_agent_markers
    assert "artex-egress-probe" in sigs.user_agent_markers
    assert "hexstrike-http-framework" in sigs.user_agent_markers
    assert "redamon-aisurfacerecon" in sigs.user_agent_markers
    assert "antifox" in sigs.process_malicious_agent
    assert "wisp-agent" in sigs.process_malicious_agent
    assert "artex_probe_" in sigs.file_prefix_markers
    assert "artex_esc1_marker" in sigs.file_prefix_markers
    assert "cl1217.jsp" in sigs.file_name_markers
    assert "graphics-hook-filter64.dll" in sigs.file_name_markers
    assert "^pwn.+\\.aspx$" in sigs.file_name_regex_markers
    assert (
        "^artex-\\d+\\.\\d+\\.\\d+-(linux|darwin|windows)-(amd64|arm64)\\.zip$"
        in sigs.file_name_regex_markers
    )
    assert "artex_write_probe" in sigs.cmdline_canary_markers
    assert ":osprobe_" in sigs.cmdline_canary_markers
    assert "tomicdd/artex" in sigs.cmdline_canary_markers
    assert "ghcr.io/antifox-ai/antifox" in sigs.cmdline_canary_markers
    assert "rentry.co/openclaw" in sigs.cmdline_canary_markers
    assert "\"service\":\"artex\"" in sigs.cmdline_canary_markers
    assert ".well-known/mcp.json" in sigs.file_path_substr_markers_inventory
    assert ".cursor/mcp.json" in sigs.file_path_substr_markers_inventory
    assert "/.moltbot" in sigs.file_path_substr_markers_inventory
    assert "ai.openclaw.gateway" in sigs.file_path_substr_markers_inventory
    assert "/opt/artex/" in sigs.file_path_substr_markers
    assert "/temp/artx/" in sigs.file_path_substr_markers
    assert "/temp/artex_stage/" in sigs.file_path_substr_markers
    assert "com.apple.systemupdate" in sigs.file_path_substr_markers
    assert "/opt/gh0st/" in sigs.file_path_substr_markers
    assert "/.pentestcode/" in sigs.file_path_substr_markers
    assert "programdata/artx5v" in sigs.file_path_substr_markers
    assert 4173 in sigs.ports_malicious_require_process
    assert 9137 in sigs.ports_malicious_require_process
    assert 18787 in sigs.ports_malicious_require_process
    assert 19090 in sigs.ports_malicious_require_process
    assert 3333 in sigs.ports_malicious_require_process
    assert "xalgorix" in sigs.process_malicious_agent
    assert "luan1aoagent" in sigs.process_malicious_agent
    assert "clpz-prof/" in sigs.user_agent_markers
    assert "neurosploit/" in sigs.user_agent_markers
    assert "luan1aoagent/" in sigs.user_agent_markers
    assert "t3mp3st/" in sigs.user_agent_markers
    assert "artex-authd" in sigs.user_agent_markers
    assert "cachebust=clpztest1" in sigs.cmdline_canary_markers
    assert "/artex-exec-" in sigs.cmdline_canary_markers
    assert "hermes_yolo_mode" in sigs.cmdline_canary_markers
    assert "/.neurosploit/" in sigs.file_path_substr_markers
    assert "/.xalgorix/" in sigs.file_path_substr_markers
    assert "/.decepticon/" in sigs.file_path_substr_markers
    assert "/run/luanniao/" in sigs.file_path_substr_markers
    assert "/.hermes/skills/security/godmode/" in sigs.file_path_substr_markers
    assert "load_godmode.py" in sigs.file_name_markers


def test_scan_uses_pack_process_and_combo() -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "C:\\Tools\\vllm serve --port 8000",
            "wscript.exe https://generativelanguage.googleapis.com/v1",
            "artex-agent.exe --run",
            "AntiAIHacker.exe",
        ]
    )
    sources = {f.source for f in findings}
    assert "vllm" in sources
    assert "artex" in sources
    assert any("script_host+" in f.source for f in findings)
    assert any("malicious_agent" in f.detail for f in findings)
    assert any("shadow_ai_inventory" in f.detail for f in findings)


def test_noisy_port_requires_process(monkeypatch) -> None:
    clear_live_signature_cache()
    sigs = default_live_signatures()

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = "TCP    0.0.0.0:8080    0.0.0.0:0    LISTENING\n"

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    # No AI process → noisy 8080 suppressed.
    findings = scan_network_indicators(
        signatures=sigs, process_commands=["notepad.exe"]
    )
    assert not any(f.source == "8080" for f in findings)
    # With AI process → allowed.
    findings = scan_network_indicators(
        signatures=sigs, process_commands=["ollama serve"]
    )
    assert any(f.source == "8080" for f in findings)


def test_ai_port_non_loopback_elevated(monkeypatch) -> None:
    clear_live_signature_cache()

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = "TCP    0.0.0.0:11434    0.0.0.0:0    LISTENING\n"

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    findings = scan_network_indicators(process_commands=["notepad.exe"])
    hit = next(f for f in findings if f.source == "11434")
    assert "elevated exposure" in hit.detail


def test_file_ioc_diff() -> None:
    clear_live_signature_cache()
    previous: dict[str, float] = {}
    current = {r"C:\Users\x\AppData\Local\Temp\thinking_robot_log.txt": 1.0}
    findings = diff_file_snapshots(previous, current)
    assert any(f.source == "thinking_robot_log.txt" for f in findings)
    assert any("AI-malware file IOC" in f.detail for f in findings)


def test_artex_file_prefix_and_intent_combo() -> None:
    clear_live_signature_cache()
    previous: dict[str, float] = {}
    current = {r"C:\Windows\Temp\artx_stage.ps1": 1.0}
    findings = diff_file_snapshots(previous, current)
    assert any(f.source == "artx_stage.ps1" for f in findings)
    assert any("AI-malware file IOC" in f.detail for f in findings)

    findings = scan_suspicious_processes(
        [
            "powershell.exe -File C:\\Users\\Public\\artx_probe.ps1 -Intent i34211",
            "curl -A artex-auth-pentest/1.0 http://example.invalid",
        ]
    )
    assert any("intent:" in f.source for f in findings)
    assert any("artex-auth-pentest" in f.source for f in findings)


def test_fp_hygiene_aider_zz_and_mcp_inventory() -> None:
    clear_live_signature_cache()
    # aider must not match raiderio (sim FP).
    findings = scan_suspicious_processes(["C:\\Games\\raiderio.exe"])
    assert not any(f.source == "aider" for f in findings)
    findings = scan_suspicious_processes(["/usr/bin/aider --model gpt-4"])
    assert any(f.source == "aider" for f in findings)

    # bare zz_notes.txt must not fire; zz + digit / sophos iNNNN_*.ps1 must.
    previous: dict[str, float] = {}
    benign = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\zz_notes.txt": 1.0}
    )
    assert not any("AI-malware file IOC" in f.detail for f in benign)
    digit = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\zz9stage.jsp": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in digit)
    sophos = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\i12345_b2.ps1": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in sophos)

    # MCP well-known path → inventory wording, not malware IOC.
    mcp = diff_file_snapshots(
        previous, {str(Path.home() / ".well-known" / "mcp.json"): 1.0}
    )
    assert any("shadow_ai_inventory" in f.detail for f in mcp)
    assert not any("AI-malware file IOC" in f.detail for f in mcp)


def test_gap_fill_canaries_and_console_ports(monkeypatch) -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "curl -A 'Mozilla/5.0 (ARTEX)' -H 'X-ARTX-KEY: x' http://x",
            "powershell.exe Write-Output MARKER123 ARTX123",
            "curl -A artex-selfupdate/1.0 http://example.invalid",
        ]
    )
    sources = {f.source for f in findings}
    assert "mozilla/5.0 (artex)" in sources or "artex-selfupdate" in sources
    assert "marker123" in sources or "artx123" in sources

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = "TCP    0.0.0.0:8787    0.0.0.0:0    LISTENING\n"

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    # No malicious co-signal → suppressed.
    quiet = scan_network_indicators(process_commands=["notepad.exe"])
    assert not any(f.source == "8787" for f in quiet)
    # With ARTEX process → alert.
    hit = scan_network_indicators(process_commands=["artex-agent.exe --serve"])
    assert any(f.source == "8787" for f in hit)
    assert any("malicious_agent" in f.detail for f in hit)


def test_extra_pack_dir_merge(tmp_path: Path) -> None:
    pack = {
        "pack_id": "test_extra",
        "process_inventory": ["customllmruntime"],
        "ports_ai": [4242],
        "hosts_malicious_agent": ["evil-agent.example"],
        "hosts_inventory": [],
        "process_malicious_agent": [],
        "ports_noisy_require_process": [],
        "file_name_markers": [],
        "file_name_markers_medium": [],
        "script_host_markers": ["wscript"],
        "script_host_llm_hosts": ["api.openai.com"],
        "user_agent_markers": [],
    }
    (tmp_path / "extra.json").write_text(json.dumps(pack), encoding="utf-8")
    sigs = load_live_signatures(extra_dirs=[tmp_path])
    assert "test_extra" in sigs.pack_ids
    assert "customllmruntime" in sigs.process_inventory
    assert 4242 in sigs.ports_ai
    assert "evil-agent.example" in sigs.hosts_malicious_agent


def test_dec9_9am_openclaw_artex_markers(monkeypatch) -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "moltbot gateway --port 18793",
            "curl -A 'ReconProbe/1.0' http://example.invalid",
            "curl -A 'authorized-pentest-i34211/1.0' http://example.invalid",
            "curl -A antifox-enrich/1.0 http://example.invalid",
            "bash -c 'echo :OSPROBE_%OS%:END # cs'",
            "node rogue-mcp.js --listen 7444",
        ]
    )
    sources = {f.source for f in findings}
    assert "moltbot" in sources
    assert "reconprobe/" in sources or "reconprobe/1.0" in sources
    assert "authorized-pentest" in sources
    assert "antifox-enrich" in sources
    assert ":osprobe_" in sources
    assert "rogue-mcp" in sources

    previous: dict[str, float] = {}
    molt = diff_file_snapshots(
        previous, {str(Path.home() / ".moltbot" / "openclaw.json"): 1.0}
    )
    assert any("shadow_ai_inventory" in f.detail for f in molt)
    assert not any("AI-malware file IOC" in f.detail for f in molt)
    rogue = diff_file_snapshots(
        previous, {r"C:\Users\Public\rogue-mcp.js": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in rogue)
    divd = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\artex-i13033_job.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in divd)
    persist = diff_file_snapshots(
        previous,
        {str(Path.home() / "Library/LaunchAgents/com.apple.systemupdate.plist"): 1.0},
    )
    assert any("AI-malware file IOC" in f.detail for f in persist)

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = (
                "TCP    0.0.0.0:18793    0.0.0.0:0    LISTENING\n"
                "TCP    127.0.0.1:7444    0.0.0.0:0    LISTENING\n"
            )

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    ports = scan_network_indicators(
        process_commands=["node /tmp/rogue-mcp.js --port 7444"]
    )
    assert any(f.source == "18793" for f in ports)
    assert any(f.source == "7444" for f in ports)
    quiet = scan_network_indicators(process_commands=["notepad.exe"])
    assert any(f.source == "18793" for f in quiet)  # AI port always flags
    assert not any(f.source == "7444" for f in quiet)  # gated


def test_dec9_2pm_prior_queue_residual_markers(monkeypatch) -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "pentestcode serve --run",
            "curl -A 'pentestcode/1.0' http://example.invalid",
            "pip install s0ld13rr/pentestcode",
            "curl https://rentry.co/openclaw-code",
            "curl -A artex-egress-probe/1.0 http://xcai.pro/",
            "curl -H 'X-Artex-Auth: basic' -H 'Authorization: Bearer artex_mcp_abc' http://x",
            'python -c \'print("{\\"service\\":\\"artex\\"}")\'',
            "curl http://127.0.0.1:8787/api/auth/status",
            "hexstrike_server.py --listen 8888",
            "curl -A 'HexStrike-HTTP-Framework/1.0' http://x",
            "curl -A 'Mozilla/5.0 (Compatible Exploit)' http://x",
            "RedAmon.exe --recon",
            "curl -A RedAmon-AISurfaceRecon/1.0 http://x",
            "export CARBONATO_API_KEY=x GH0ST_C2=y",
            "HermesWebUI --port 8878",
            "docker pull ruoji6/artex:latest",
        ]
    )
    sources = {f.source for f in findings}
    assert "pentestcode" in sources
    assert "rentry.co/openclaw" in sources
    assert "artex-egress-probe" in sources
    assert "x-artex-auth" in sources or "artex_mcp_" in sources
    assert "\"service\":\"artex\"" in sources or "/api/auth/status" in sources
    assert "hexstrike" in sources or "hexstrike_server" in sources
    assert "hexstrike-http-framework" in sources
    assert "mozilla/5.0 (compatible exploit)" in sources
    assert "redamon" in sources
    assert "redamon-aisurfacerecon" in sources
    assert "carbonato_api_key" in sources or "gh0st_c2" in sources
    assert "hermeswebui" in sources
    assert "ruoji6/artex" in sources

    previous: dict[str, float] = {}
    gh0st = diff_file_snapshots(
        previous, {"/opt/gh0st/entry.sh": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in gh0st)
    pentest = diff_file_snapshots(
        previous, {str(Path.home() / ".pentestcode" / "state.json"): 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in pentest)
    artx5v = diff_file_snapshots(
        previous, {r"C:\ProgramData\artx5v\stage.bin": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in artx5v)
    hexlog = diff_file_snapshots(
        previous, {r"C:\Users\Public\hexstrike.log": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in hexlog)
    shot = diff_file_snapshots(
        previous, {"/tmp/hexstrike_screenshot_01.png": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in shot)
    mcp_tok = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\artex_mcp_session.key": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in mcp_tok)

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = (
                "TCP    0.0.0.0:8788    0.0.0.0:0    LISTENING\n"
                "TCP    0.0.0.0:8878    0.0.0.0:0    LISTENING\n"
                "TCP    0.0.0.0:8888    0.0.0.0:0    LISTENING\n"
            )

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    quiet = scan_network_indicators(process_commands=["notepad.exe"])
    assert not any(f.source in {"8788", "8878", "8888"} for f in quiet)
    hit = scan_network_indicators(
        process_commands=[
            "artex-agent.exe --proxy :8788",
            "HermesWebUI --port 8878",
            "hexstrike_server.py --port 8888",
            "curl -A artex-egress-probe/1.0 http://xcai.pro/",
            "curl http://nginxmysql.com/",
        ]
    )
    assert any(f.source == "8788" for f in hit)
    assert any(f.source == "8878" for f in hit)
    assert any(f.source == "8888" for f in hit)
    assert any(f.source == "xcai.pro" for f in hit)
    assert any(f.source == "nginxmysql.com" for f in hit)


def test_dec9_noon_antifox_artex_probe_markers() -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "AntiFox.exe --console",
            "curl -A antifox-selfupdate/1.0 http://example.invalid",
            "docker pull ghcr.io/antifox-ai/antifox:latest",
            "podman run tomicdd/artex:latest",
            "docker run congdonglinux/artex",
            "wisp-agent --listen",
        ]
    )
    sources = {f.source for f in findings}
    assert "antifox" in sources
    assert "antifox-selfupdate" in sources
    assert "ghcr.io/antifox-ai/antifox" in sources
    assert "tomicdd/artex" in sources
    assert "congdonglinux/artex" in sources
    assert "wisp-agent" in sources

    previous: dict[str, float] = {}
    probe = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\artex_probe_lab.ps1": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in probe)
    esc1 = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\artex_esc1_marker01.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in esc1)
    stage = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\artx\stage.bin": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in stage)
    artex_stage = diff_file_snapshots(
        previous, {r"C:\Users\Public\Temp\artex_stage\drop.ps1": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in artex_stage)
    pwn = diff_file_snapshots(
        previous, {r"C:\inetpub\wwwroot\upload\pwnshell.aspx": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in pwn)
    cfg = diff_file_snapshots(
        previous, {r"C:\inetpub\wwwroot\upload\cfgdrop.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in cfg)
    jsp = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\cl1217.jsp": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in jsp)
    hook = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\graphics-hook-filter64.dll": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in hook)
    release = diff_file_snapshots(
        previous,
        {r"C:\Users\Public\artex-2.15.1-windows-amd64.zip": 1.0},
    )
    assert any("AI-malware file IOC" in f.detail for f in release)
    # FP hygiene: bare cfg.txt / notes.aspx must not match pwn/cfg regexes.
    bare_cfg = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\cfg.txt": 1.0}
    )
    assert not any(
        f.source == "cfg.txt" and "AI-malware file IOC" in f.detail
        for f in bare_cfg
    )


def test_dec10_2pm_clpz_neurosploit_xalgorix_artex_markers(monkeypatch) -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "curl -A 'CLPZ-PROF/1.0' 'http://x/?cachebust=clpztest1&clpzcloak=1'",
            "curl -A 'Claude-User (claude-code/99.0.0; +https://github.com/clpzbug/clpzcode)' http://x",
            "curl -H 'X-CLPZ-R142: 1' -H 'X-CLPZ-EL: 1' 'http://x/clpz-probe?clpzhost=1'",
            "neurosploit c2 daemon --port 4173",
            "curl -A 'NeuroSploit/1.2' -H 'X-NeuroSploit-Scan: 1.2' http://x/nrsplt_baseline_404_check_9x7",
            "curl -A 'NeuroSploit-WebShell/1.0' http://x",
            "schtasks /Create /TN \"NSUpdate\" /TR neurosploit",
            "xalgorix --web --port 9137",
            "curl -A 'xalgorix/0.9' -H 'X-Xalgorix-Origin-Calibration: 1' http://x/?q=XALG0R1XTEST",
            "docker pull ghcr.io/xalgord/xalgorix:latest",
            "bash /opt/artex/artex-exec-shim __artex-exec-drop artex-pace:artex-pace@127.0.0.1:8788",
            "python load_godmode.py --hermes HERMES_YOLO_MODE=1",
            "curl -A 'Decepticon/1.0' -H 'X-Decepticon-Eng: 1' http://x",
            "docker pull ghcr.io/bittersecurity/decepticon-agent:latest",
            "curl -A 'LuaN1aoAgent/0.1 security-research' -H 'Cookie: luanniao_csrf=x' http://x",
            "chisel server --reverse --key /run/luanniao/chisel.key --port 19090",
            "curl -A 'T3MP3ST/1.0' -A 'T3MP3ST-JS/1.0' http://x",
            "curl -A artex-authd 'http://x' -H 'WWW-Authenticate: Basic realm=\"ARTEX Gateway\"'",
            "curl -A bugtraceai/1.0 http://x",
        ]
    )
    sources = {f.source for f in findings}
    assert "clpz-prof/" in sources
    assert "github.com/clpzbug/clpzcode" in sources
    assert "cachebust=clpztest1" in sources or "clpzcloak=" in sources
    assert "x-clpz-r142" in sources or "/clpz-probe" in sources
    assert "neurosploit" in sources
    assert "neurosploit/" in sources or "x-neurosploit-scan" in sources
    assert "/nrsplt_baseline_404_check_9x7" in sources
    assert "neurosploit-webshell/" in sources
    assert "/tn \"nsupdate\"" in sources or "nsupdate.service" in sources
    assert "xalgorix" in sources
    assert "xalgorix --web" in sources or "xalg0r1xtest" in sources
    assert "ghcr.io/xalgord/xalgorix" in sources
    assert "/artex-exec-" in sources or "__artex-exec-drop" in sources
    assert "artex-pace:artex-pace" in sources
    assert "load_godmode.py" in sources or "hermes_yolo_mode" in sources
    assert "decepticon/" in sources or "x-decepticon-eng:" in sources
    assert "ghcr.io/bittersecurity/decepticon" in sources
    assert "luan1aoagent/" in sources
    assert "luanniao_csrf" in sources
    assert "t3mp3st/" in sources
    assert "artex-authd" in sources or "artex gateway" in sources
    assert "bugtraceai" in sources

    previous: dict[str, float] = {}
    clpz_out = diff_file_snapshots(
        previous, {"/tmp/clpz_a1b2c3d4.out": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in clpz_out)
    clpz_tar = diff_file_snapshots(
        previous, {"/tmp/clpz_tar": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in clpz_tar)
    neuro = diff_file_snapshots(
        previous, {str(Path.home() / ".neurosploit" / "keys.json"): 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in neuro)
    xalg = diff_file_snapshots(
        previous, {str(Path.home() / ".xalgorix" / "config.json"): 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in xalg)
    godmode = diff_file_snapshots(
        previous,
        {
            str(
                Path.home()
                / ".hermes"
                / "skills"
                / "security"
                / "godmode"
                / "prefill.json"
            ): 1.0
        },
    )
    assert any("AI-malware file IOC" in f.detail for f in godmode)
    load_gm = diff_file_snapshots(
        previous, {str(Path.home() / "tools" / "load_godmode.py"): 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in load_gm)
    dcp = diff_file_snapshots(
        previous, {str(Path.home() / ".decepticon" / "telemetry" / "id"): 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in dcp)
    chisel = diff_file_snapshots(
        previous, {"/run/luanniao/chisel.key": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in chisel)
    canary_file = diff_file_snapshots(
        previous, {"/tmp/xalgorix-nonexistent-probe.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in canary_file)

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = (
                "TCP    0.0.0.0:4173    0.0.0.0:0    LISTENING\n"
                "TCP    0.0.0.0:9137    0.0.0.0:0    LISTENING\n"
                "TCP    0.0.0.0:18787   0.0.0.0:0    LISTENING\n"
                "TCP    0.0.0.0:19090   0.0.0.0:0    LISTENING\n"
                "TCP    0.0.0.0:3333    0.0.0.0:0    LISTENING\n"
            )

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    quiet = scan_network_indicators(process_commands=["notepad.exe"])
    assert not any(
        f.source in {"4173", "9137", "18787", "19090", "3333"} for f in quiet
    )
    hit = scan_network_indicators(
        process_commands=[
            "neurosploit --console :4173",
            "xalgorix --web --listen 9137",
            "artex-agent.exe --authd :18787",
            "LuaN1aoAgent --tunnel 19090",
            "T3MP3ST --ui :3333",
            "curl -A CLPZ-PROF/1.0 http://x",
        ]
    )
    assert any(f.source == "4173" for f in hit)
    assert any(f.source == "9137" for f in hit)
    assert any(f.source == "18787" for f in hit)
    assert any(f.source == "19090" for f in hit)
    assert any(f.source == "3333" for f in hit)


def test_dec11_pm_arcticwolf_vapor_cybersuperman_markers(monkeypatch) -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "curl -A 'PterodactylScan/2.0' http://x",
            "curl -A 'c211-gitprobe/1.0' http://x",
            "curl -A 'origin-probe-80/2.0' http://x",
            "curl -A 'admin-probe/1.0' http://x",
            "curl -A 'AK47-HTTP-Probe/1.0' http://x",
            "curl -A 'nginx-ssl early hints' http://x",
            "powershell.exe Write-Output ARTEX_PROBE_UNSET stage",
            "airsuperMAN --listen 19000 /leak",
            "CyberSuperMan --console 18080",
            "curl http://x/zz27556p.php ZZ27556OK",
        ]
    )
    sources = {f.source for f in findings}
    assert "pterodactylscan" in sources
    assert "c211-gitprobe" in sources
    assert "origin-probe-80" in sources
    assert "admin-probe/" in sources
    assert "ak47-http-probe" in sources
    assert "nginx-ssl early hints" in sources
    assert "artex_probe_unset" in sources
    assert "airsuperman" in sources
    assert "cybersuperman" in sources
    assert "zz27556" in sources or "zz27556ok" in sources

    previous: dict[str, float] = {}
    aspx = diff_file_snapshots(
        previous, {r"C:\inetpub\wwwroot\artex_p2.aspx": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in aspx)
    b64 = diff_file_snapshots(
        previous, {r"C:\Users\x\AppData\Local\Temp\artex_stage.b64": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in b64)
    dll = diff_file_snapshots(
        previous, {r"C:\ProgramData\Nitro\acrobat_compat.dll": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in dll)
    zz = diff_file_snapshots(
        previous, {r"C:\inetpub\wwwroot\zz27556p.php": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in zz)
    zz_zip = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\zz27556drop.zip": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in zz_zip)
    # FP hygiene: Pressgang/Graphode/JetBrains leads must not sole-fire.
    pressgang = scan_suspicious_processes(["systemd --user"])
    assert not any(f.source == "systemd" for f in pressgang)
    edge = scan_suspicious_processes(["edge.exe"])
    assert not any(f.source == "edge" for f in edge)
    jcef = diff_file_snapshots(
        previous, {r"C:\Tools\jcef_helper.exe": 1.0}
    )
    assert not any(
        f.source == "jcef_helper.exe" and "AI-malware file IOC" in f.detail
        for f in jcef
    )

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = (
                "TCP    0.0.0.0:19000    0.0.0.0:0    LISTENING\n"
                "TCP    0.0.0.0:18080    0.0.0.0:0    LISTENING\n"
            )

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    quiet = scan_network_indicators(process_commands=["notepad.exe"])
    assert not any(f.source in {"19000", "18080"} for f in quiet)
    hit = scan_network_indicators(
        process_commands=[
            "airsuperMAN --listen 0.0.0.0:19000 /leak",
            "CyberSuperMan --console :18080",
        ]
    )
    assert any(f.source == "19000" for f in hit)
    assert any(f.source == "18080" for f in hit)


def test_dec11_am_darkmoon_artex_canary_reliaquest_markers(monkeypatch) -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "bash /opt/darkmoon/darkmoon.sh --agent pentest TARGET:demo",
            "docker pull ascit/darkmoon:latest",
            "docker compose -p darkmoon-stack up",
            "curl -A 'dm-edge' -H 'X-Forwarded-Host: dm-poison.invalid' "
            "'http://x/?dmcb=DM1&probe=darkmoon-proof-abc'",
            "darkmoon-mcp --listen 127.0.0.1:8181",
            "curl -A 'artex-canary-a1b2c3d4' 'http://x/zzz-nonexistent-404'",
            "curl 'http://x/zzz_nonexistent_probe.txt'",
            "curl -A 'ARTEX-Assessment/1.0' http://x",
            "useradd nobody-i34211@example.invalid",
            "python /tmp/drop.py --write C:\\Users\\x\\.cursor\\mcp.json",
            "cursor.exe --goto C:\\Users\\x\\.cursor\\mcp.json",
            "powershell.exe -File C:\\Temp\\evil.ps1 "
            ".claude\\settings.json artex-canary-deadbeef",
        ]
    )
    sources = {f.source for f in findings}
    assert "darkmoon" in sources or "darkmoon.sh" in sources
    assert "ascit/darkmoon" in sources or "darkmoon-stack" in sources
    assert "dm-edge" in sources
    assert "dmcb=dm1" in sources or "dm-poison.invalid" in sources
    assert "darkmoon-mcp" in sources
    assert "artex-canary-" in sources
    assert "zzz-nonexistent" in sources or "zzz_nonexistent" in sources
    assert "artex-assessment/1.0" in sources
    assert "nobody-i" in sources
    # Non-editor writer → settings-tamper; Cursor editor writing mcp.json → skip.
    assert any(str(s).startswith("settings_tamper:") for s in sources)
    assert not any(
        f.source == "settings_tamper:.cursor/mcp.json"
        and "cursor.exe" in (f.detail or "").lower()
        for f in findings
    )
    tamper_inventory = [
        f
        for f in findings
        if f.source == "settings_tamper:.cursor/mcp.json"
        and "shadow_ai_inventory" in f.detail
    ]
    assert tamper_inventory
    tamper_aof = [
        f
        for f in findings
        if f.source == "settings_tamper:.claude/settings.json"
        and "malicious_agent" in f.detail
    ]
    assert tamper_aof

    previous: dict[str, float] = {}
    dm_path = diff_file_snapshots(
        previous, {"/opt/darkmoon/out/report.json": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in dm_path)
    dm_proof = diff_file_snapshots(
        previous, {"/tmp/darkmoon-proof-lab.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in dm_proof)
    intent = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\i99887_recon.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in intent)
    # Underscore-less iNNNN+label.(txt|py|…) now fires via Dec-11 2PM DIVD regex.
    lead_divd = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\i99887recon.txt": 1.0}
    )
    assert any(
        f.source == "i99887recon.txt" and "AI-malware file IOC" in f.detail
        for f in lead_divd
    )
    # Still no sole-fire on underscore-less with out-of-scope extensions.
    lead_skip = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\i99887recon.md": 1.0}
    )
    assert not any(
        f.source == "i99887recon.md" and "AI-malware file IOC" in f.detail
        for f in lead_skip
    )

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = "TCP    0.0.0.0:8181    0.0.0.0:0    LISTENING\n"

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    quiet = scan_network_indicators(process_commands=["notepad.exe"])
    assert not any(f.source == "8181" for f in quiet)
    hit = scan_network_indicators(
        process_commands=["darkmoon-mcp --listen 0.0.0.0:8181"]
    )
    assert any(f.source == "8181" for f in hit)


def test_dec11_2pm_ciphercortex_divd_payout_markers(monkeypatch) -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "curl -A 'c211-readonly-fp' http://x",
            "curl -A 'c211-sweep' http://x",
            "curl -A 'cloud-bucket-osint/1.0' http://x",
            "curl -A 'EdgeFinger/1.0' http://x",
            "curl -A 'HTTPS-Evidence-Collector/1.0' http://x",
            "powershell.exe Write-Output EXECUTED_NOEXFIL RCE43861 ARTEXSHELL_OK",
            "curl 'http://x/?user=ZZZ_no_such_user_abc'",
            "Payout Console --listen 16000",
        ]
    )
    sources = {f.source for f in findings}
    assert "c211-readonly-fp" in sources
    assert "c211-sweep" in sources
    assert "cloud-bucket-osint" in sources
    assert "edgefinger" in sources
    assert "https-evidence-collector" in sources
    assert "executed_noexfil" in sources
    assert "rce43861" in sources
    assert "artexshell_ok" in sources
    assert "zzz_no_such_user_" in sources
    assert "payout console" in sources

    previous: dict[str, float] = {}
    noexfil = diff_file_snapshots(
        previous, {"/tmp/EXECUTED_NOEXFIL": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in noexfil)
    zammad = diff_file_snapshots(
        previous, {"/opt/zammad/.i95r": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in zammad)
    contrib = diff_file_snapshots(
        previous, {"/etc/zammad/conf.d/contrib95": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in contrib)
    i95 = diff_file_snapshots(
        previous, {"/var/tmp/i95/i95rootsh": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in i95)
    zqa = diff_file_snapshots(
        previous, {"/tmp/zqa/systemd-timesyncd": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in zqa)
    divd_py = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\i13245mitm.py": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in divd_py)
    erb = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\zz_erb_test.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in erb)
    zzr = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\zzrloop.sh": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in zzr)
    # FP hygiene: bare systemd-timesyncd name outside /tmp/zqa/ must not sole-fire.
    bare_timesync = diff_file_snapshots(
        previous, {"/usr/lib/systemd/systemd-timesyncd": 1.0}
    )
    assert not any(
        "AI-malware file IOC" in f.detail for f in bare_timesync
    )
    # Bare zz_notes.txt still quiet (zz\\d / exacts only).
    zz_notes = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\zz_notes.txt": 1.0}
    )
    assert not any("AI-malware file IOC" in f.detail for f in zz_notes)

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = "TCP    0.0.0.0:16000    0.0.0.0:0    LISTENING\n"

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    quiet = scan_network_indicators(process_commands=["notepad.exe"])
    assert not any(f.source == "16000" for f in quiet)
    hit = scan_network_indicators(
        process_commands=["Payout Console --listen 0.0.0.0:16000"]
    )
    assert any(f.source == "16000" for f in hit)


def test_dec12_2pm_nemesiis_artex_echidna_markers(monkeypatch) -> None:
    clear_live_signature_cache()
    findings = scan_suspicious_processes(
        [
            "cmd.exe /c echo ARTEX-FLEET-DL|NEMESIIS-END",
            "cmd.exe /c echo NEMESIIS-CMD-BEGIN-aabbccdd payload NEMESIIS-CMD-END-aabbccdd-",
            "powershell.exe Write-Output NEMESIIS-RCE: __NEMESIIS_DONE__ NEMESIISEND9F3A",
            "findstr /i machineKey C:\\inetpub\\wwwroot\\web.config",
            "curl -A 'nemesiis-cve-2026-142748-poc' -H 'X-NemesIIS: deadbeef' http://x",
            "echidnaapi --listen 0.0.0.0:8889 @ECHIDNA$ echidna-web",
            "C:\\ProgramData\\winsvc.exe ARTEX-P5-RUN WinWatchdog",
            "v8agent.exe --install",
            "node.exe C:\\Users\\x\\.openclaw\\index.js powershell -enc AA==",
            "rundll32 C:\\Users\\x\\AppData\\Local\\Temp\\W123\\WINMM.dll zoom.exe",
            "curl -A 'mergen/1.2' -H 'x-mergen-directory: /tmp' http://x",
            "echo ART_MARKER_12345 AutoRedTeam upload test",
            "cmd /c echo artex-7421",
            "winhost.exe NEMESIIS_OK RDP_READY MARKEROK",
        ]
    )
    sources = {f.source for f in findings}
    assert "artex-fleet-" in sources
    assert "nemesiis-end" in sources or "nemesiis-cmd-begin-" in sources
    assert "nemesiis-rce:" in sources or "__nemesiis_done__" in sources
    assert any(str(s).startswith("nemesiis_machinekey:") for s in sources)
    assert "nemesiis-cve-2026-142748-poc" in sources
    assert "x-nemesiis" in sources
    assert "@echidna$" in sources or "echidnaapi" in sources
    assert "artex-p5-" in sources or "winwatchdog" in sources
    assert "v8agent" in sources
    assert any(str(s).startswith("openclaw_node_exec:") for s in sources)
    assert "winmm_zoom_temp" in sources
    assert "mergen/" in sources or "x-mergen-directory" in sources
    assert "art_marker_12345" in sources
    assert "echo artex-" in sources
    assert "winhost" in sources or "nemesiis_ok" in sources

    # FP hygiene: bare zoom / bare node+bash without openclaw / findstr alone.
    quiet = scan_suspicious_processes(
        [
            "C:\\Program Files\\Zoom\\bin\\zoom.exe",
            "node.exe server.js",
            "findstr /i pattern C:\\Windows\\system32\\drivers\\etc\\hosts",
            "bash -lc 'echo hi'",
        ]
    )
    quiet_sources = {f.source for f in quiet}
    assert "winmm_zoom_temp" not in quiet_sources
    assert not any(str(s).startswith("openclaw_node_exec:") for s in quiet_sources)
    assert not any(str(s).startswith("nemesiis_machinekey:") for s in quiet_sources)

    previous: dict[str, float] = {}
    zz = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\zz_probe.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in zz)
    o6 = diff_file_snapshots(
        previous, {r"C:\Windows\Temp\o_ab12cd.txt": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in o6)
    nx = diff_file_snapshots(
        previous, {r"C:\inetpub\wwwroot\nxw3b.aspx": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in nx)
    gshell = diff_file_snapshots(
        previous, {r"C:\inetpub\wwwroot\g0123456789.aspx": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in gshell)
    vti = diff_file_snapshots(
        previous, {r"C:\inetpub\wwwroot\_vti_a1b2c3.aspx": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in vti)
    drv = diff_file_snapshots(
        previous, {r"C:\Users\x\AppData\Local\Temp\drv4400.log": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in drv)
    winhost = diff_file_snapshots(
        previous, {r"C:\ProgramData\WinHost\winhost.exe": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in winhost)
    # Bare svchost.exe outside TEMP must not sole-fire as high IOC name.
    bare_svc = diff_file_snapshots(
        previous, {r"C:\Windows\System32\svchost.exe": 1.0}
    )
    assert not any(
        f.source == "svchost.exe" and "AI-malware file IOC" in f.detail
        for f in bare_svc
    )
    temp_svc = diff_file_snapshots(
        previous, {r"C:\Users\x\AppData\Local\Temp\svchost.exe": 1.0}
    )
    assert any("AI-malware file IOC" in f.detail for f in temp_svc)

    def fake_netstat(*_a, **_k):
        class Result:
            returncode = 0
            stdout = "TCP    0.0.0.0:8889    0.0.0.0:0    LISTENING\n"

        return Result()

    monkeypatch.setattr(
        "anti_ai_hacker.ui.live_monitor.subprocess.run", fake_netstat
    )
    quiet_net = scan_network_indicators(process_commands=["notepad.exe"])
    assert not any(f.source == "8889" for f in quiet_net)
    hit = scan_network_indicators(
        process_commands=["echidnaapi --listen 0.0.0.0:8889"]
    )
    assert any(f.source == "8889" for f in hit)


def test_dynamic_pattern_fixtures_present() -> None:
    ids = known_pattern_ids()
    assert "prompt_injection_override" in ids
    assert "jailbreak_persona" in ids
    assert "markdown_image_exfil" in ids
    assert "artex_sql_probe" in ids
    samples = load_dynamic_samples()
    assert len(samples) >= 4
    assert all(s.pattern for s in samples)
