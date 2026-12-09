"""Live threat-intel xref (NVD / KEV / advisories) — mocked HTTP, no network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from anti_ai_hacker.ui.containment import ContainmentCandidate
from anti_ai_hacker.ui.containment_prompt import (
    OfferDecision,
    describe_delete_confirm,
    describe_quarantine_confirm,
    run_containment_offer,
)
from anti_ai_hacker.ui.live_signatures import (
    clear_live_signature_cache,
    load_live_signatures,
)
from anti_ai_hacker.ui.threat_intel_xref import (
    IntelRef,
    cross_ref_threat_intel,
    enrich_containment_candidate,
    keywords_for_candidate,
    match_kev_entries,
    merge_intel_refs,
    pack_intel_tags_block,
    prefer_cve_kev_research_tags,
)


def _nvd_payload(*items: tuple[str, str]) -> bytes:
    vulns = []
    for cve_id, title in items:
        vulns.append(
            {
                "cve": {
                    "id": cve_id,
                    "descriptions": [{"lang": "en", "value": title}],
                }
            }
        )
    return json.dumps(
        {
            "resultsPerPage": len(vulns),
            "startIndex": 0,
            "totalResults": len(vulns),
            "vulnerabilities": vulns,
        }
    ).encode("utf-8")


def _kev_payload(*rows: tuple[str, str, str]) -> bytes:
    vulns = [
        {
            "cveID": cve,
            "vulnerabilityName": name,
            "product": product,
            "vendorProject": "Test",
            "shortDescription": name,
        }
        for cve, name, product in rows
    ]
    return json.dumps(
        {
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": "test",
            "count": len(vulns),
            "vulnerabilities": vulns,
        }
    ).encode("utf-8")


@pytest.fixture()
def intel_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cache = tmp_path / "threat_intel_cache"
    monkeypatch.setenv("ANTI_AI_HACKER_THREAT_INTEL_CACHE", str(cache))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    return cache


def test_keywords_for_gh0st_install_path() -> None:
    keys = keywords_for_candidate(
        path="/opt/gh0st/entry.sh",
        threat_id="live:file:entry.sh",
        detail="AI-malware file IOC appeared: /opt/gh0st/entry.sh",
        source="entry.sh",
    )
    assert "gh0st" in keys


def test_prefer_cve_kev_research_tags_order() -> None:
    tags = prefer_cve_kev_research_tags(
        ["family:artex", "cve:CVE-2024-1111"],
        cve_ids=["CVE-2024-9999"],
        kev_ids=["CVE-2024-9999"],
        advisory_ids=["ICSA-26-001-01"],
    )
    assert tags[0] == "cve:CVE-2024-9999"
    assert tags[1] == "kev:CVE-2024-9999"
    assert tags[2] == "advisory:ICSA-26-001-01"
    assert "family:artex" in tags
    # Dedup existing cve tag.
    assert tags.count("cve:CVE-2024-1111") == 1


def test_pack_intel_tags_block_shape() -> None:
    block = pack_intel_tags_block(
        marker="gh0st",
        cve_ids=["cve-2024-1234"],
        kev_ids=["CVE-2024-1234"],
        titles={"CVE-2024-1234": "Example RAT CVE"},
    )
    assert block["marker"] == "gh0st"
    assert block["cve_ids"] == ["CVE-2024-1234"]
    assert "cve:CVE-2024-1234" in block["research_tags"]


def test_cross_ref_live_nvd_kev_advisory_mocked(intel_cache: Path) -> None:
    del intel_cache

    def fake_get(
        url: str, headers: Any = None, timeout: float = 20.0
    ) -> tuple[int, bytes, dict[str, str]]:
        del headers, timeout
        if "services.nvd.nist.gov" in url:
            return 200, _nvd_payload(
                ("CVE-2024-5555", "Gh0st remote access trojan related issue")
            ), {}
        if "known_exploited_vulnerabilities.json" in url:
            return 200, _kev_payload(
                ("CVE-2024-5555", "Gh0st RAT KEV entry", "Gh0st")
            ), {}
        if url.endswith("index.txt"):
            return 200, b"2024/icsa-24-gh0st-01.json\n2024/other.json\n", {}
        if "icsa-24-gh0st-01.json" in url:
            return 200, json.dumps(
                {
                    "document": {
                        "title": "CISA Advisory ICSA-24-GH0ST-01 Gh0st",
                        "tracking": {"id": "ICSA-24-GH0ST-01"},
                    }
                }
            ).encode("utf-8"), {}
        return 404, b"missing", {}

    result = cross_ref_threat_intel(
        path="/opt/gh0st/entry.sh",
        threat_id="live:file:entry.sh",
        detail="AI-malware file IOC appeared: /opt/gh0st/entry.sh",
        source="entry.sh",
        http_get=fake_get,
        live=True,
        throttle_nvd=False,
    )
    assert result.status in ("ok", "partial")
    kinds = {r.kind for r in result.refs}
    ids = {r.id for r in result.refs}
    assert "cve" in kinds
    assert "kev" in kinds
    assert "CVE-2024-5555" in ids
    assert any(r.kind == "advisory" for r in result.refs)


def test_cross_ref_offline_fallback_when_live_fails(intel_cache: Path) -> None:
    del intel_cache
    pack_tags = [
        pack_intel_tags_block(
            marker="gh0st",
            cve_ids=["CVE-2023-9999"],
            kev_ids=["CVE-2023-9999"],
            titles={"CVE-2023-9999": "Offline pack Gh0st tag"},
        )
    ]

    def fail_get(
        url: str, headers: Any = None, timeout: float = 20.0
    ) -> tuple[int, bytes, dict[str, str]]:
        del url, headers, timeout
        raise OSError("network down")

    result = cross_ref_threat_intel(
        path="/opt/gh0st/entry.sh",
        detail="IOC /opt/gh0st/entry.sh",
        pack_intel_tags=pack_tags,
        http_get=fail_get,
        live=True,
        throttle_nvd=False,
    )
    assert result.status in ("offline_pack", "unavailable")
    assert any(r.id == "CVE-2023-9999" for r in result.refs)
    assert "offline" in result.note.lower() or "unavailable" in result.note.lower()
    ui = result.format_for_ui()
    assert "CVE-2023-9999" in ui
    assert "Live threat-intel cross-reference" in ui


def test_match_kev_and_merge_prefers_live() -> None:
    catalog = json.loads(
        _kev_payload(("CVE-2024-1", "Live KEV title", "prod")).decode("utf-8")
    )
    kev = match_kev_entries(catalog, cve_ids=["CVE-2024-1"])
    offline = (
        IntelRef(
            kind="kev",
            id="CVE-2024-1",
            title="Offline title",
            source="offline_pack",
        ),
    )
    merged = merge_intel_refs(kev, offline)
    assert len(merged) == 1
    assert merged[0].source == "kev"
    assert merged[0].title == "Live KEV title"


def test_enrich_and_confirmation_strings_include_intel(
    intel_cache: Path, tmp_path: Path
) -> None:
    del intel_cache

    def fake_get(
        url: str, headers: Any = None, timeout: float = 20.0
    ) -> tuple[int, bytes, dict[str, str]]:
        del headers, timeout
        if "nvd.nist.gov" in url:
            return 200, _nvd_payload(
                ("CVE-2024-7777", "PentestCode related CVE title")
            ), {}
        if "known_exploited" in url:
            return 200, _kev_payload(
                ("CVE-2024-7777", "PentestCode KEV", "PentestCode")
            ), {}
        if url.endswith("index.txt"):
            return 200, b"", {}
        return 404, b"", {}

    path = str(tmp_path / "Program Files" / "PentestCode" / "pentestcode.exe")
    candidate = ContainmentCandidate(
        candidate_id="c1",
        threat_id="live:file:pentestcode.exe",
        path=path,
        description="test candidate",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {path}",
        source="pentestcode.exe",
    )
    enriched = enrich_containment_candidate(
        candidate,
        http_get=fake_get,
        live=True,
        throttle_nvd=False,
        pack_intel_tags=[],
    )
    assert enriched.intel_xref is not None
    assert enriched.intel_xref.status in ("ok", "partial")
    offer = enriched.describe_for_user()
    assert "CVE-2024-7777" in offer
    assert "Live threat-intel cross-reference" in offer
    q = describe_quarantine_confirm(enriched)
    d = describe_delete_confirm(enriched)
    assert "CVE-2024-7777" in q
    assert "CVE-2024-7777" in d
    assert "Confirm QUARANTINE?" in q
    assert "Confirm PERMANENT DELETE?" in d


def test_run_containment_offer_enriches_before_prompt(
    intel_cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_QUARANTINE", str(tmp_path / "q"))
    target = tmp_path / "opt" / "gh0st" / "entry.sh"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"x")

    seen: dict[str, Any] = {}

    def fake_get(
        url: str, headers: Any = None, timeout: float = 20.0
    ) -> tuple[int, bytes, dict[str, str]]:
        del headers, timeout
        if "nvd.nist.gov" in url:
            return 200, _nvd_payload(("CVE-2024-4242", "Gh0st CVE")), {}
        if "known_exploited" in url:
            return 200, _kev_payload(("CVE-2024-4242", "Gh0st KEV", "gh0st")), {}
        if url.endswith("index.txt"):
            return 200, b"", {}
        return 404, b"", {}

    def enrich(c: ContainmentCandidate) -> ContainmentCandidate:
        return enrich_containment_candidate(
            c, http_get=fake_get, live=True, throttle_nvd=False, pack_intel_tags=[]
        )

    def prompt(c: ContainmentCandidate) -> OfferDecision:
        seen["ui"] = c.describe_for_user()
        seen["q"] = describe_quarantine_confirm(c)
        assert c.intel_xref is not None
        assert "CVE-2024-4242" in c.describe_for_user()
        return OfferDecision(choice="ignore")

    candidate = ContainmentCandidate(
        candidate_id="c",
        threat_id="live:file:entry.sh",
        path=str(target),
        description="d",
        finding_category="file",
        finding_detail=f"AI-malware file IOC appeared: {target}",
        source="entry.sh",
    )
    result = run_containment_offer(
        candidate, prompt=prompt, enrich=enrich, show_result=False
    )
    assert result.ok
    assert "CVE-2024-4242" in seen["ui"]
    assert "CVE-2024-4242" in seen["q"]
    # File untouched on ignore.
    assert target.is_file()


def test_run_containment_offer_still_allows_when_xref_unavailable(
    intel_cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTI_AI_HACKER_QUARANTINE", str(tmp_path / "q"))
    target = tmp_path / "opt" / "gh0st" / "p.bin"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"payload")

    pack_tags = [
        pack_intel_tags_block(
            marker="gh0st",
            cve_ids=["CVE-2022-0001"],
            titles={"CVE-2022-0001": "Pack fallback"},
        )
    ]

    def fail_get(
        url: str, headers: Any = None, timeout: float = 20.0
    ) -> tuple[int, bytes, dict[str, str]]:
        del url, headers, timeout
        raise TimeoutError("offline")

    def enrich(c: ContainmentCandidate) -> ContainmentCandidate:
        return enrich_containment_candidate(
            c,
            http_get=fail_get,
            live=True,
            throttle_nvd=False,
            pack_intel_tags=pack_tags,
        )

    def prompt(c: ContainmentCandidate) -> OfferDecision:
        text = c.describe_for_user()
        assert "unavailable" in text.lower() or "offline" in text.lower()
        assert "CVE-2022-0001" in text
        return OfferDecision(choice="quarantine", quarantine_confirmed=True)

    candidate = ContainmentCandidate(
        candidate_id="c",
        threat_id="t",
        path=str(target),
        description="d",
        finding_category="file",
        finding_detail=str(target),
        source="p.bin",
    )
    result = run_containment_offer(
        candidate, prompt=prompt, enrich=enrich, show_result=False
    )
    assert result.ok
    assert not target.exists()


def test_signature_packs_expose_intel_tags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_live_signature_cache()
    pack_dir = tmp_path / "packs"
    pack_dir.mkdir()
    (pack_dir / "demo.json").write_text(
        json.dumps(
            {
                "pack_id": "demo_intel",
                "process_inventory": [],
                "intel_tags": [
                    pack_intel_tags_block(
                        marker="hermes",
                        cve_ids=["CVE-2021-0007"],
                        kev_ids=["CVE-2021-0007"],
                    )
                ],
            }
        ),
        encoding="utf-8",
    )
    sigs = load_live_signatures(extra_dirs=[pack_dir])
    assert any(t.get("marker") == "hermes" for t in sigs.intel_tags)
    clear_live_signature_cache()


def test_local_mirror_not_used_as_intel_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mirror = tmp_path / "local_mirror"
    mirror.mkdir()
    monkeypatch.setenv("ANTI_AI_HACKER_LOCAL_MIRROR", str(mirror))
    monkeypatch.setenv("ANTI_AI_HACKER_THREAT_INTEL_CACHE", str(tmp_path / "ticache"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))

    def fake_get(
        url: str, headers: Any = None, timeout: float = 20.0
    ) -> tuple[int, bytes, dict[str, str]]:
        del headers, timeout
        if "known_exploited" in url:
            return 200, _kev_payload(("CVE-2020-1", "x", "y")), {}
        if "nvd.nist.gov" in url:
            return 200, _nvd_payload(), {}
        if url.endswith("index.txt"):
            return 200, b"", {}
        return 404, b"", {}

    cross_ref_threat_intel(
        path="/opt/gh0st/x",
        detail="gh0st",
        http_get=fake_get,
        live=True,
        throttle_nvd=False,
    )
    # KEV cache must land in threat_intel_cache, not local_mirror.
    assert (tmp_path / "ticache" / "kev_catalog.json").is_file()
    assert list(mirror.iterdir()) == []
