"""
Live threat-intel cross-reference (NVD CVE, CISA KEV, NIST/CISA advisories).

Runs **before** containment quarantine/delete is offered for installed-payload
candidates. Failures are non-fatal: offline signature-pack intel tags remain
the fallback, and permission-gated containment still proceeds with an explicit
"live xref unavailable" note.

Local mirror authority (``local_mirror/authority.json``) is **never** written
here — this module only caches public intel JSON under the threat-intel cache
directory. Config/authority changes stay local-wins.

Public sources (stdlib ``urllib`` only)
---------------------------------------
* NVD CVE API 2.0 — ``https://services.nvd.nist.gov/rest/json/cves/2.0``
  Rate limit (no API key): **5 requests / rolling 30s**. Optional key via env
  ``NVD_API_KEY`` / header ``apiKey`` raises the published ceiling to 50/30s.
  This product uses data from the NVD API but is not endorsed or certified by
  the NVD.
* CISA KEV catalog JSON —
  ``https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json``
  Static feed; no published query API or hard rate limit. Cached on disk
  (default TTL 6h); prefer conditional / infrequent polls.
* CISA CSAF advisory indexes (GitHub raw, cisagov/CSAF) — lightweight
  ``index.txt`` lines matched by keyword; optional single CSAF JSON fetch for
  a short title. Practical stand-in for NIST/CISA advisory correlation when a
  full CSAF mirror is impractical at contain-time.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Mapping, Sequence

from anti_ai_hacker import __version__
from anti_ai_hacker.bots.paths import threat_intel_cache_dir as _paths_threat_intel_cache_dir

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_JSON_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
CSAF_IT_INDEX_URL = (
    "https://raw.githubusercontent.com/cisagov/CSAF/develop/"
    "csaf_files/IT/white/index.txt"
)
CSAF_OT_INDEX_URL = (
    "https://raw.githubusercontent.com/cisagov/CSAF/develop/"
    "csaf_files/OT/white/index.txt"
)
CSAF_IT_BASE = (
    "https://raw.githubusercontent.com/cisagov/CSAF/develop/"
    "csaf_files/IT/white/"
)
CSAF_OT_BASE = (
    "https://raw.githubusercontent.com/cisagov/CSAF/develop/"
    "csaf_files/OT/white/"
)

USER_AGENT = f"AntiAIHacker-ThreatIntelXref/{__version__}"
NVD_MIN_INTERVAL_SEC = 6.0  # NIST guidance: sleep several seconds between calls
KEV_CACHE_TTL_SEC = 6 * 60 * 60
DEFAULT_NVD_RESULTS = 5
MAX_ADVISORY_TITLE_FETCHES = 2

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
KEV_ID_RE = re.compile(r"\b(?:KEV:)?(CVE-\d{4}-\d{4,})\b", re.IGNORECASE)
# CISA advisory-ish tokens: AA26-001A, ICSA-26-001-01, ICSMA-26-001-01, etc.
ADVISORY_ID_RE = re.compile(
    r"\b(?:AA|ICSA|ICSMA|AA\d{2}|VU)#?-?\d{2,}-\d{2,}[A-Z0-9-]*\b",
    re.IGNORECASE,
)

HttpGet = Callable[[str, Mapping[str, str] | None, float], tuple[int, bytes, dict[str, str]]]
XrefStatus = Literal["ok", "partial", "unavailable", "skipped", "offline_pack"]

# Family / marker keywords useful for keywordSearch (installed-payload intel).
_FAMILY_KEYWORDS: tuple[str, ...] = (
    "gh0st",
    "ghost rat",
    "hermes",
    "carbonato",
    "pentestcode",
    "artex",
    "artx",
    "openclaw",
    "hexstrike",
    "redamon",
    "cyberstrike",
    "lazyown",
    "pentagi",
)


@dataclass(frozen=True)
class IntelRef:
    """One formal-intel identifier with a short title for UI surfaces."""

    kind: Literal["cve", "kev", "advisory"]
    id: str
    title: str = ""
    source: str = ""  # nvd | kev | csaf | offline_pack | research

    def label(self) -> str:
        title = (self.title or "").strip()
        if title:
            short = title if len(title) <= 80 else title[:77] + "…"
            return f"{self.id} — {short}"
        return self.id


@dataclass(frozen=True)
class ThreatIntelXrefResult:
    """Outcome of a live (+ offline fallback) cross-reference pass."""

    status: XrefStatus
    refs: tuple[IntelRef, ...] = ()
    note: str = ""
    live_attempted: bool = False
    failures: tuple[str, ...] = ()
    queried_at: str = ""

    def format_for_ui(self, *, max_refs: int = 8) -> str:
        """Human text for containment offer / confirm dialogs."""
        lines: list[str] = ["Live threat-intel cross-reference:"]
        if self.status == "unavailable":
            lines.append(
                "Live xref unavailable — using offline signature packs as "
                "fallback. Containment remains permission-gated."
            )
            if self.note:
                lines.append(self.note)
        elif self.status == "offline_pack":
            lines.append(
                "Live xref unavailable/offline; showing offline pack intel tags."
            )
        elif self.status == "partial":
            lines.append(
                "Partial live xref (some feeds failed); offline pack tags merged."
            )
        elif self.status == "skipped":
            lines.append(self.note or "Live xref skipped.")
        else:
            lines.append("Matched formal IDs (NVD / CISA KEV / advisories):")

        if self.refs:
            for ref in self.refs[:max_refs]:
                kind = ref.kind.upper()
                lines.append(f"  • [{kind}] {ref.label()}")
            if len(self.refs) > max_refs:
                lines.append(f"  • … +{len(self.refs) - max_refs} more")
        elif self.status in ("ok", "partial"):
            lines.append("  • No CVE/KEV/advisory match for this candidate.")

        if self.failures and self.status != "unavailable":
            lines.append("Feed notes: " + "; ".join(self.failures[:3]))
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "note": self.note,
            "live_attempted": self.live_attempted,
            "failures": list(self.failures),
            "queried_at": self.queried_at,
            "refs": [asdict(r) for r in self.refs],
        }


def threat_intel_cache_dir() -> Path:
    """
    Disk cache for public intel JSON only.

    Never under ``local_mirror/`` — authority/config remain local source of truth.
    Override: ``ANTI_AI_HACKER_THREAT_INTEL_CACHE``.
    """
    return _paths_threat_intel_cache_dir()


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def default_http_get(
    url: str,
    headers: Mapping[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, bytes, dict[str, str]]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json,text/plain,*/*"}
    if headers:
        req_headers.update(dict(headers))
    request = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp.read(), raw_headers
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code), body, hdrs


class _NvdThrottle:
    """Process-wide spacing for NVD calls (public 5/30s; sleep ~6s between)."""

    def __init__(self, min_interval: float = NVD_MIN_INTERVAL_SEC) -> None:
        self._min_interval = min_interval
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            gap = self._min_interval - (now - self._last)
            if gap > 0:
                time.sleep(gap)
            self._last = time.monotonic()


_NVD_THROTTLE = _NvdThrottle()


def extract_cve_ids(*texts: str) -> tuple[str, ...]:
    found: list[str] = []
    seen: set[str] = set()
    for text in texts:
        for match in CVE_RE.finditer(text or ""):
            cve = match.group(0).upper()
            if cve not in seen:
                seen.add(cve)
                found.append(cve)
    return tuple(found)


def extract_advisory_ids(*texts: str) -> tuple[str, ...]:
    found: list[str] = []
    seen: set[str] = set()
    for text in texts:
        for match in ADVISORY_ID_RE.finditer(text or ""):
            adv = match.group(0).upper()
            if adv not in seen:
                seen.add(adv)
                found.append(adv)
    return tuple(found)


def keywords_for_candidate(
    *,
    path: str = "",
    threat_id: str = "",
    detail: str = "",
    source: str = "",
    extra: Iterable[str] = (),
) -> tuple[str, ...]:
    """Derive search keywords from an installed-payload candidate."""
    blob = " ".join(
        p for p in (path, threat_id, detail, source, *extra) if p
    ).lower()
    keys: list[str] = []
    seen: set[str] = set()

    def add(token: str) -> None:
        t = token.strip().lower()
        if len(t) < 3 or t in seen:
            return
        seen.add(t)
        keys.append(t)

    for family in _FAMILY_KEYWORDS:
        if family in blob:
            add(family)

    # Basename without extension.
    name = Path(path.replace("\\", "/")).name
    stem = Path(name).stem if name else ""
    if stem and stem.lower() not in {"unknown", "payload", "agent", "entry"}:
        add(stem)

    if source:
        add(Path(source.replace("\\", "/")).stem)

    for cve in extract_cve_ids(path, threat_id, detail, source):
        add(cve)

    return tuple(keys[:8])


def prefer_cve_kev_research_tags(
    existing_tags: Sequence[str] | None = None,
    *,
    cve_ids: Sequence[str] = (),
    kev_ids: Sequence[str] = (),
    advisory_ids: Sequence[str] = (),
) -> list[str]:
    """
    Research tagging helper: prefer attaching CVE/KEV/advisory ids when known.

    Tags feed signature packs via the ``intel_tags`` JSON array (see owner doc).
    """
    out: list[str] = []
    seen: set[str] = set()

    def push(tag: str) -> None:
        key = tag.lower()
        if key in seen:
            return
        seen.add(key)
        out.append(tag)

    for cve in cve_ids:
        push(f"cve:{cve.upper()}")
    for kev in kev_ids:
        cid = kev.upper().removeprefix("KEV:")
        push(f"kev:{cid}")
    for adv in advisory_ids:
        push(f"advisory:{adv.upper()}")
    for tag in existing_tags or ():
        push(str(tag).strip())
    return out


def pack_intel_tags_block(
    *,
    marker: str,
    cve_ids: Sequence[str] = (),
    kev_ids: Sequence[str] = (),
    advisory_ids: Sequence[str] = (),
    titles: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Shape for a signature-pack ``intel_tags`` entry (offline fallback)."""
    titles = dict(titles or {})
    return {
        "marker": marker.lower().strip(),
        "cve_ids": [c.upper() for c in cve_ids],
        "kev_ids": [k.upper().removeprefix("KEV:") for k in kev_ids],
        "advisory_ids": [a.upper() for a in advisory_ids],
        "titles": {k.upper(): v for k, v in titles.items()},
        "research_tags": prefer_cve_kev_research_tags(
            cve_ids=cve_ids, kev_ids=kev_ids, advisory_ids=advisory_ids
        ),
    }


def intel_refs_from_pack_tags(
    pack_tags: Sequence[Mapping[str, Any]],
    *,
    haystack: str,
) -> tuple[IntelRef, ...]:
    """Match offline pack ``intel_tags`` markers against candidate text."""
    lowered = haystack.lower()
    refs: list[IntelRef] = []
    seen: set[tuple[str, str]] = set()
    titles_global: dict[str, str] = {}

    for entry in pack_tags:
        marker = str(entry.get("marker") or "").strip().lower()
        if marker and marker not in lowered:
            continue
        titles = {
            str(k).upper(): str(v)
            for k, v in dict(entry.get("titles") or {}).items()
        }
        titles_global.update(titles)
        for cve in entry.get("cve_ids") or []:
            cid = str(cve).upper()
            key = ("cve", cid)
            if key not in seen:
                seen.add(key)
                refs.append(
                    IntelRef(
                        kind="cve",
                        id=cid,
                        title=titles.get(cid, ""),
                        source="offline_pack",
                    )
                )
        for kev in entry.get("kev_ids") or []:
            kid = str(kev).upper().removeprefix("KEV:")
            key = ("kev", kid)
            if key not in seen:
                seen.add(key)
                refs.append(
                    IntelRef(
                        kind="kev",
                        id=kid,
                        title=titles.get(kid, titles.get(f"KEV:{kid}", "")),
                        source="offline_pack",
                    )
                )
        for adv in entry.get("advisory_ids") or []:
            aid = str(adv).upper()
            key = ("advisory", aid)
            if key not in seen:
                seen.add(key)
                refs.append(
                    IntelRef(
                        kind="advisory",
                        id=aid,
                        title=titles.get(aid, ""),
                        source="offline_pack",
                    )
                )
    return tuple(refs)


def _nvd_api_key() -> str:
    return (
        os.environ.get("NVD_API_KEY", "").strip()
        or os.environ.get("NIST_NVD_API_KEY", "").strip()
    )


def lookup_nvd_cves(
    *,
    keywords: Sequence[str] = (),
    cve_ids: Sequence[str] = (),
    http_get: HttpGet | None = None,
    throttle: bool = True,
    results_per_page: int = DEFAULT_NVD_RESULTS,
) -> tuple[list[IntelRef], list[str]]:
    """Query NVD CVE API 2.0 by id and/or keywordSearch."""
    get = http_get or default_http_get
    refs: list[IntelRef] = []
    failures: list[str] = []
    seen: set[str] = set()
    headers: dict[str, str] = {}
    key = _nvd_api_key()
    if key:
        headers["apiKey"] = key

    def _ingest(payload: dict[str, Any]) -> None:
        for item in payload.get("vulnerabilities") or []:
            cve_obj = (item or {}).get("cve") or {}
            cve_id = str(cve_obj.get("id") or "").upper()
            if not cve_id or cve_id in seen:
                continue
            title = ""
            for desc in cve_obj.get("descriptions") or []:
                if str(desc.get("lang") or "").lower() == "en":
                    title = str(desc.get("value") or "").strip()
                    break
            if not title and cve_obj.get("descriptions"):
                title = str((cve_obj["descriptions"][0] or {}).get("value") or "")
            # Prefer CISA KEV name when NVD embeds it.
            kev_name = str(cve_obj.get("cisaVulnerabilityName") or "").strip()
            if kev_name:
                title = kev_name
            seen.add(cve_id)
            refs.append(
                IntelRef(kind="cve", id=cve_id, title=title[:200], source="nvd")
            )

    for cve_id in cve_ids:
        if throttle:
            _NVD_THROTTLE.wait()
        url = f"{NVD_CVE_API}?cveId={urllib.parse.quote(cve_id.upper())}"
        try:
            status, body, _hdrs = get(url, headers, 20.0)
            if status != 200:
                failures.append(f"NVD {cve_id}: HTTP {status}")
                continue
            _ingest(json.loads(body.decode("utf-8")))
        except Exception as exc:  # noqa: BLE001
            failures.append(f"NVD {cve_id}: {exc}")

    # One keyword search using the strongest family token.
    keyword = next((k for k in keywords if not k.upper().startswith("CVE-")), "")
    if keyword:
        if throttle:
            _NVD_THROTTLE.wait()
        qs = urllib.parse.urlencode(
            {
                "keywordSearch": keyword,
                "resultsPerPage": max(1, min(int(results_per_page), 20)),
            }
        )
        url = f"{NVD_CVE_API}?{qs}"
        try:
            status, body, _hdrs = get(url, headers, 20.0)
            if status != 200:
                failures.append(f"NVD keyword={keyword!r}: HTTP {status}")
            else:
                _ingest(json.loads(body.decode("utf-8")))
        except Exception as exc:  # noqa: BLE001
            failures.append(f"NVD keyword={keyword!r}: {exc}")

    return refs, failures


def _kev_cache_path() -> Path:
    return threat_intel_cache_dir() / "kev_catalog.json"


def load_kev_catalog(
    *,
    http_get: HttpGet | None = None,
    cache_ttl_sec: float = KEV_CACHE_TTL_SEC,
    force_refresh: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Load CISA KEV JSON (disk cache; does not touch local_mirror)."""
    failures: list[str] = []
    cache = _kev_cache_path()
    if not force_refresh and cache.is_file():
        age = time.time() - cache.stat().st_mtime
        if age <= cache_ttl_sec:
            try:
                return json.loads(cache.read_text(encoding="utf-8")), failures
            except (OSError, json.JSONDecodeError) as exc:
                failures.append(f"KEV cache read: {exc}")

    get = http_get or default_http_get
    try:
        status, body, _hdrs = get(KEV_JSON_URL, None, 30.0)
        if status != 200:
            failures.append(f"KEV catalog: HTTP {status}")
            if cache.is_file():
                try:
                    return json.loads(cache.read_text(encoding="utf-8")), failures
                except (OSError, json.JSONDecodeError):
                    pass
            return {}, failures
        data = json.loads(body.decode("utf-8"))
        cache.write_text(json.dumps(data), encoding="utf-8")
        return data, failures
    except Exception as exc:  # noqa: BLE001
        failures.append(f"KEV catalog: {exc}")
        if cache.is_file():
            try:
                return json.loads(cache.read_text(encoding="utf-8")), failures
            except (OSError, json.JSONDecodeError):
                pass
        return {}, failures


def match_kev_entries(
    catalog: Mapping[str, Any],
    *,
    cve_ids: Sequence[str] = (),
    keywords: Sequence[str] = (),
) -> list[IntelRef]:
    wanted = {c.upper() for c in cve_ids}
    keys = [k.lower() for k in keywords if k and not k.upper().startswith("CVE-")]
    refs: list[IntelRef] = []
    seen: set[str] = set()
    for row in catalog.get("vulnerabilities") or []:
        cve = str(row.get("cveID") or "").upper()
        name = str(row.get("vulnerabilityName") or "").strip()
        product = str(row.get("product") or "")
        vendor = str(row.get("vendorProject") or "")
        desc = str(row.get("shortDescription") or "")
        blob = f"{cve} {name} {product} {vendor} {desc}".lower()
        hit = cve in wanted or any(k in blob for k in keys)
        if not hit or not cve or cve in seen:
            continue
        seen.add(cve)
        refs.append(
            IntelRef(
                kind="kev",
                id=cve,
                title=name or desc[:120],
                source="kev",
            )
        )
    return refs


def lookup_cisa_advisories(
    *,
    keywords: Sequence[str] = (),
    advisory_ids: Sequence[str] = (),
    http_get: HttpGet | None = None,
    fetch_titles: bool = True,
) -> tuple[list[IntelRef], list[str]]:
    """
    Match CISA CSAF index lines (IT + OT) by keyword / advisory id.

    Practical contain-time advisory cross-ref without cloning the full CSAF tree.
    """
    get = http_get or default_http_get
    failures: list[str] = []
    keys = [k.lower() for k in keywords if k]
    want_ids = {a.upper() for a in advisory_ids}
    hits: list[tuple[str, str, str]] = []  # (id, relative_path, base_url)

    for index_url, base in (
        (CSAF_IT_INDEX_URL, CSAF_IT_BASE),
        (CSAF_OT_INDEX_URL, CSAF_OT_BASE),
    ):
        try:
            status, body, _hdrs = get(index_url, None, 20.0)
            if status != 200:
                failures.append(f"CSAF index {index_url.split('/')[-3]}: HTTP {status}")
                continue
            text = body.decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            failures.append(f"CSAF index: {exc}")
            continue
        for line in text.splitlines():
            rel = line.strip()
            if not rel or rel.startswith("#") or not rel.endswith(".json"):
                continue
            stem = Path(rel).stem.upper()  # e.g. ICSA-26-001-01
            blob = rel.lower()
            if want_ids and stem in want_ids:
                hits.append((stem, rel, base))
            elif keys and any(k.replace(" ", "-") in blob or k in blob for k in keys):
                hits.append((stem, rel, base))
            if len(hits) >= 8:
                break
        if len(hits) >= 8:
            break

    refs: list[IntelRef] = []
    title_fetches = 0
    for adv_id, rel, base in hits:
        title = ""
        if fetch_titles and title_fetches < MAX_ADVISORY_TITLE_FETCHES:
            title_fetches += 1
            try:
                status, body, _hdrs = get(base + rel, None, 15.0)
                if status == 200:
                    doc = json.loads(body.decode("utf-8"))
                    title = str(
                        ((doc.get("document") or {}).get("title"))
                        or (
                            ((doc.get("document") or {}).get("tracking") or {}).get(
                                "id"
                            )
                        )
                        or ""
                    )
            except Exception as exc:  # noqa: BLE001
                failures.append(f"CSAF {adv_id} title: {exc}")
        refs.append(
            IntelRef(
                kind="advisory",
                id=adv_id,
                title=title[:200],
                source="csaf",
            )
        )
    return refs, failures


def merge_intel_refs(*groups: Iterable[IntelRef]) -> tuple[IntelRef, ...]:
    """Dedupe refs; prefer live sources over offline_pack; keep first title."""
    priority = {"nvd": 0, "kev": 0, "csaf": 0, "research": 1, "offline_pack": 2}
    best: dict[tuple[str, str], IntelRef] = {}
    for group in groups:
        for ref in group:
            key = (ref.kind, ref.id.upper())
            existing = best.get(key)
            if existing is None:
                best[key] = replace(ref, id=ref.id.upper())
                continue
            if priority.get(ref.source, 9) < priority.get(existing.source, 9):
                title = ref.title or existing.title
                best[key] = replace(ref, id=ref.id.upper(), title=title)
            elif not existing.title and ref.title:
                best[key] = replace(existing, title=ref.title)
    # Stable-ish order: kev, cve, advisory then id.
    kind_order = {"kev": 0, "cve": 1, "advisory": 2}
    ordered = sorted(
        best.values(),
        key=lambda r: (kind_order.get(r.kind, 9), r.id),
    )
    return tuple(ordered)


def cross_ref_threat_intel(
    *,
    path: str = "",
    threat_id: str = "",
    detail: str = "",
    source: str = "",
    pack_intel_tags: Sequence[Mapping[str, Any]] | None = None,
    http_get: HttpGet | None = None,
    live: bool = True,
    throttle_nvd: bool = True,
) -> ThreatIntelXrefResult:
    """
    Live NVD + KEV + CSAF advisory cross-ref with offline pack fallback.

    When ``live`` is False or every live feed fails, returns offline pack refs
    (if any) with status ``offline_pack`` / ``unavailable``.
    """
    queried_at = _utc_now()
    keywords = keywords_for_candidate(
        path=path, threat_id=threat_id, detail=detail, source=source
    )
    cve_ids = extract_cve_ids(path, threat_id, detail, source, *keywords)
    advisory_ids = extract_advisory_ids(path, threat_id, detail, source)
    haystack = " ".join([path, threat_id, detail, source])
    offline = intel_refs_from_pack_tags(pack_intel_tags or (), haystack=haystack)

    if not live:
        status: XrefStatus = "offline_pack" if offline else "skipped"
        return ThreatIntelXrefResult(
            status=status,
            refs=offline,
            note="Live xref disabled; offline signature-pack tags only.",
            live_attempted=False,
            queried_at=queried_at,
        )

    if not keywords and not cve_ids and not advisory_ids and not offline:
        # Still attempt nothing useful — mark unavailable lightly.
        return ThreatIntelXrefResult(
            status="unavailable",
            refs=(),
            note="No searchable keywords/CVE ids for live xref.",
            live_attempted=False,
            queried_at=queried_at,
        )

    failures: list[str] = []
    live_refs: list[IntelRef] = []

    # NVD
    nvd_refs, nvd_fail = lookup_nvd_cves(
        keywords=keywords,
        cve_ids=cve_ids,
        http_get=http_get,
        throttle=throttle_nvd,
    )
    failures.extend(nvd_fail)
    live_refs.extend(nvd_refs)
    nvd_cves = [r.id for r in nvd_refs]

    # KEV
    catalog, kev_fail = load_kev_catalog(http_get=http_get)
    failures.extend(kev_fail)
    if catalog:
        live_refs.extend(
            match_kev_entries(
                catalog,
                cve_ids=tuple({*cve_ids, *nvd_cves}),
                keywords=keywords,
            )
        )
    elif not kev_fail:
        failures.append("KEV catalog empty")

    # Advisories
    adv_refs, adv_fail = lookup_cisa_advisories(
        keywords=keywords,
        advisory_ids=advisory_ids,
        http_get=http_get,
    )
    failures.extend(adv_fail)
    live_refs.extend(adv_refs)

    merged = merge_intel_refs(live_refs, offline)
    any_live_success = bool(nvd_refs) or bool(catalog) or bool(adv_refs)
    all_failed = (
        bool(nvd_fail)
        and (not catalog)
        and bool(adv_fail or not adv_refs)
        and not any_live_success
    )

    if all_failed and not live_refs:
        return ThreatIntelXrefResult(
            status="offline_pack" if offline else "unavailable",
            refs=offline,
            note=(
                "Live xref unavailable — offline signature packs remain the "
                "fallback. Containment is still permission-gated."
            ),
            live_attempted=True,
            failures=tuple(failures),
            queried_at=queried_at,
        )

    if failures and (live_refs or offline):
        return ThreatIntelXrefResult(
            status="partial",
            refs=merged,
            note="Some live feeds failed; merged with offline pack tags.",
            live_attempted=True,
            failures=tuple(failures),
            queried_at=queried_at,
        )

    return ThreatIntelXrefResult(
        status="ok",
        refs=merged,
        note="" if merged else "Live xref completed; no formal ID matches.",
        live_attempted=True,
        failures=tuple(failures),
        queried_at=queried_at,
    )


def enrich_containment_candidate(
    candidate: Any,
    *,
    pack_intel_tags: Sequence[Mapping[str, Any]] | None = None,
    http_get: HttpGet | None = None,
    live: bool = True,
    throttle_nvd: bool = True,
) -> Any:
    """
    Attach ``intel_xref`` onto a ``ContainmentCandidate`` (frozen dataclass).

    Import of ``ContainmentCandidate`` is deferred to avoid cycles.
    """
    from anti_ai_hacker.ui.containment import ContainmentCandidate
    from anti_ai_hacker.ui.live_signatures import default_live_signatures

    if not isinstance(candidate, ContainmentCandidate):
        raise TypeError("candidate must be ContainmentCandidate")

    tags = pack_intel_tags
    if tags is None:
        tags = default_live_signatures().intel_tags

    result = cross_ref_threat_intel(
        path=candidate.path,
        threat_id=candidate.threat_id,
        detail=candidate.finding_detail,
        source=candidate.source,
        pack_intel_tags=tags,
        http_get=http_get,
        live=live,
        throttle_nvd=throttle_nvd,
    )
    return replace(candidate, intel_xref=result)
