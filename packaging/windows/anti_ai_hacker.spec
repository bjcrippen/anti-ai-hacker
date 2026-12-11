# -*- mode: python ; coding: utf-8 -*-
# Generic AntiAIHacker.exe builds are not a supported shipping flavor.
# Use the demo or personal specs (always-on bots + miss telemetry + flavor hooks):
#   pyinstaller packaging/windows/anti_ai_hacker_demo.spec
#   pyinstaller packaging/windows/anti_ai_hacker_personal.spec

raise SystemExit(
    "anti_ai_hacker.spec is retired. Build with "
    "anti_ai_hacker_demo.spec or anti_ai_hacker_personal.spec instead."
)
