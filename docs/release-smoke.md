# Release smoke (Demo / on-demand Personal)

Harness: `python -m tools.release_smoke`  
Workflow: `.github/workflows/release-smoke.yml`  
Demo publish gate: `.github/workflows/build-windows-exe.yml` job `smoke` (`needs: smoke` before build/publish)

| Track | When smoke runs |
|-------|-----------------|
| **Demo** | Every PR/push that touches release surfaces; **required** before Demo EXE build + GitHub Release publish |
| **Personal** | Only on-demand: `workflow_dispatch` on **Release smoke** with `include_personal`, or the personal packaging workflow itself |

```bash
PYTHONPATH=. python -m tools.release_smoke              # Demo
PYTHONPATH=. python -m tools.release_smoke --personal   # Demo + Personal
PYTHONPATH=. python -m pytest tests/test_release_smoke.py -q
```

Surfaces covered: version pins, tray menu wiring, update dual-confirm dialogs, containment chooser (quarantine/delete/ignore), packaging script presence, demo publish gate, personal `workflow_dispatch`-only policy.
