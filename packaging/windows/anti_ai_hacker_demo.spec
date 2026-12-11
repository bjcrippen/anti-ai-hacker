# -*- mode: python ; coding: utf-8 -*-
# Demo/publishing build: tray UI with --demo defaults + 7-day trial + custom icon.
#   pyinstaller packaging/windows/anti_ai_hacker_demo.spec

from pathlib import Path

block_cipher = None
root = Path(SPECPATH).resolve().parents[1]
icon_path = root / "packaging" / "windows" / "AntiAIHacker.ico"
png_path = root / "packaging" / "windows" / "defended-by-ai-icon.png"
tray_path = root / "packaging" / "windows" / "tray-icon.png"
if not icon_path.is_file():
    icon_path = None

datas = []
for asset in (png_path, tray_path, icon_path):
    if asset and Path(asset).is_file():
        datas.append((str(asset), "."))
datas.append(
    (
        str(root / "anti_ai_hacker" / "data" / "live_signatures"),
        "anti_ai_hacker/data/live_signatures",
    )
)
datas.append(
    (
        str(root / "anti_ai_hacker" / "data" / "dynamic_patterns"),
        "anti_ai_hacker/data/dynamic_patterns",
    )
)
datas.append(
    (
        str(root / "anti_ai_hacker" / "data" / "daily_posts.json"),
        "anti_ai_hacker/data",
    )
)

a = Analysis(
    [str(root / "anti_ai_hacker" / "win_app.py")],
    pathex=[str(root)],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "anti_ai_hacker",
        "anti_ai_hacker.ui",
        "anti_ai_hacker.ui.tray_app",
        "anti_ai_hacker.ui.status_window",
        "anti_ai_hacker.ui.status_view",
        "anti_ai_hacker.ui.daily_posts",
        "anti_ai_hacker.ui.build_version",
        "anti_ai_hacker.ui.theme",
        "anti_ai_hacker.ui.support",
        "anti_ai_hacker.ui.support_dialog",
        "anti_ai_hacker.ui.autostart",
        "anti_ai_hacker.ui.monitor",
        "anti_ai_hacker.ui.live_monitor",
        "anti_ai_hacker.ui.live_signatures",
        "anti_ai_hacker.ui.live_settings",
        "anti_ai_hacker.ui.icon_factory",
        "anti_ai_hacker.ui.status_store",
        "anti_ai_hacker.ui.demo_data",
        "anti_ai_hacker.ui.trial",
        "anti_ai_hacker.ui.app_updater",
        "anti_ai_hacker.ui.update_progress",
        "anti_ai_hacker.ui.defender_exclusion",
        "anti_ai_hacker.ui.window_close",
        "anti_ai_hacker.ui.local_mirror",
        "anti_ai_hacker.ui.update_shutdown",
        "anti_ai_hacker.ui.single_instance",
        "anti_ai_hacker.ui.access_prompt",
        "anti_ai_hacker.ui.containment",
        "anti_ai_hacker.ui.containment_prompt",
        "anti_ai_hacker.ui.containment_candidates",
        "anti_ai_hacker.ui.miss_consent",
        "anti_ai_hacker.ui.miss_telemetry",
        "anti_ai_hacker.ui.user_feedback",
        "anti_ai_hacker.bots",
        "anti_ai_hacker.bots.scheduler",
        "anti_ai_hacker.bots.research_bot",
        "anti_ai_hacker.bots.update_bot",
        "anti_ai_hacker.bots.miss_triage",
        "anti_ai_hacker.bots.feedback_loop",
        "anti_ai_hacker.defender",
        "anti_ai_hacker.evaluation",
        "anti_ai_hacker.simulation",
        "anti_ai_hacker.improvement",
        "pystray._win32",
        "PIL.Image",
        "PIL.ImageDraw",
        "PIL.ImageFont",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[str(Path(SPECPATH) / "demo_runtime_hook.py")],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="AntiAIHacker-Demo",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(icon_path) if icon_path else None,
)
