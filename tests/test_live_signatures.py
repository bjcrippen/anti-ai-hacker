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
    assert 4891 in sigs.ports_ai
    assert 9931 in sigs.ports_ai
    assert 8000 in sigs.ports_ai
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


def test_dynamic_pattern_fixtures_present() -> None:
    ids = known_pattern_ids()
    assert "prompt_injection_override" in ids
    assert "jailbreak_persona" in ids
    assert "markdown_image_exfil" in ids
    assert "artex_sql_probe" in ids
    samples = load_dynamic_samples()
    assert len(samples) >= 4
    assert all(s.pattern for s in samples)
