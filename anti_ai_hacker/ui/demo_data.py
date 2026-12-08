"""
Preloaded synthetic demo events for sharing builds.

Demo mode uses synthetic traffic only — no real host monitoring.
"""

from __future__ import annotations

from anti_ai_hacker.ui.status_store import StatusStore


def preload_demo_status(store: StatusStore) -> None:
    """Seed the status store so viewers see detections immediately."""
    samples = [
        ("prompt-demo-01", "prompt_injection", "10.20.1.11"),
        ("phish-demo-02", "ai_phishing", "10.20.2.22"),
        ("poison-demo-03", "model_poisoning_probe", "10.20.3.33"),
        ("fuzz-demo-04", "llm_fuzz_campaign", "10.20.4.44"),
        ("scan-demo-05", "vuln_scan_bot", "10.20.5.55"),
    ]
    by_pattern = {
        "prompt_injection": {
            "classified": 4,
            "total": 4,
            "attack_like": 4,
            "blocked": 4,
            "slipped": 0,
        },
        "ai_phishing": {
            "classified": 3,
            "total": 3,
            "attack_like": 3,
            "blocked": 3,
            "slipped": 0,
        },
        "model_poisoning_probe": {
            "classified": 3,
            "total": 3,
            "attack_like": 3,
            "blocked": 3,
            "slipped": 0,
        },
        "llm_fuzz_campaign": {
            "classified": 8,
            "total": 8,
            "attack_like": 8,
            "blocked": 8,
            "slipped": 0,
        },
        "vuln_scan_bot": {
            "classified": 6,
            "total": 6,
            "attack_like": 6,
            "blocked": 6,
            "slipped": 0,
        },
        "classic_injection_marker": {
            "classified": 4,
            "total": 4,
            "attack_like": 4,
            "blocked": 4,
            "slipped": 0,
        },
        "malformed_payload": {
            "classified": 3,
            "total": 3,
            "attack_like": 3,
            "blocked": 3,
            "slipped": 0,
        },
        "benign": {
            "classified": 9,
            "total": 9,
            "attack_like": 0,
            "blocked": 0,
            "slipped": 0,
        },
    }

    for sample_id, pattern, ip in samples:
        store.note_blocked_ip(ip)
        store.add_event(
            "blocked",
            f"DEMO blocked synthetic {pattern} ({sample_id})",
            client_ip=ip,
        )

    store.record_eval(
        total=40,
        blocked=31,
        slipped=0,
        false_positives=0,
        detection_rate=1.0,
        false_positive_rate=0.0,
        by_pattern=by_pattern,
        blocked_sample_ids=[s[0] for s in samples],
    )
    store.add_event(
        "info",
        "DEMO MODE: synthetic traffic only — no real host monitoring",
    )
