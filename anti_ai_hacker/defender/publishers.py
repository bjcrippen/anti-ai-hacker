"""
Trusted code-signing publisher patterns.

Programs whose Authenticode / metadata publisher matches these patterns
bypass the classifier and quarantine buffer.

Sources (public / common trusted-publisher naming — not a CA root store):
- Microsoft Authenticode / Windows catalog signer display names
  (e.g. "Microsoft Windows", "Microsoft Corporation") as commonly
  reported by Get-AuthenticodeSignature / sigcheck Subject.
- Google / Chrome enterprise packaging docs (publisher: "Google LLC").
- Adobe Creative Cloud installer Authenticode subject
  ("Adobe Inc.", historically "Adobe Systems Incorporated").
- Mozilla Firefox Windows installer Authenticode ("Mozilla Corporation").
- Valve Steam client / Steamworks redistributable signing
  ("Valve", "Valve Corp.").
- Apple Software Update / iTunes for Windows ("Apple Inc.").
- Common enterprise AV/productivity vendors frequently listed in
  Microsoft Defender Application Control / WDAC sample allow policies
  and public AV exclusion guides (CrowdStrike, Cisco, Zoom, Slack,
  Dropbox, Oracle, Intel, NVIDIA, AMD).

These are *name substring / CN patterns*, not certificate thumbprints.
Thumbprints rotate; Subject Organization / CN strings are what tray
metadata and PE summary fields typically expose.
"""

from __future__ import annotations

# Lowercase substrings matched against publisher / Subject / CompanyName.
DEFAULT_TRUSTED_PUBLISHER_PATTERNS: tuple[str, ...] = (
    # Microsoft
    "microsoft corporation",
    "microsoft windows",
    "microsoft windows publisher",
    "microsoft code signing pca",
    # Google
    "google llc",
    "google inc",
    "google, inc",
    # Adobe
    "adobe inc",
    "adobe systems",
    # Apple
    "apple inc",
    # Mozilla
    "mozilla corporation",
    # Valve / Steam
    "valve",
    "valve corp",
    # Other common legitimate publishers
    "oracle america",
    "oracle corporation",
    "intel corporation",
    "nvidia corporation",
    "advanced micro devices",
    "cisco systems",
    "cisco webex",
    "zoom video",
    "slack technologies",
    "dropbox, inc",
    "dropbox inc",
    "crowdstrike",
    "symantec",
    "nortonlifelock",
    "avast software",
    "malwarebytes",
    "videoLAN",  # kept for VLC; matched case-insensitively after lower()
    "videolan",
    "jetbrains",
    "canonical ltd",
    "github, inc",
    "github inc",
    "electron",  # many Electron apps still carry vendor CN above; keep soft
)

PUBLISHER_SOURCES_DOC = (
    "Microsoft Authenticode Subject / Windows catalog publishers; "
    "Google LLC / Adobe Inc. / Mozilla Corporation / Valve / Apple Inc. "
    "installer Authenticode subjects; common WDAC/enterprise allow-list "
    "vendor Organization names from public docs."
)


def normalize_publisher(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(str(value).strip().lower().split())


def publisher_matches(
    publisher: str | None,
    patterns: list[str] | tuple[str, ...] | None = None,
) -> bool:
    text = normalize_publisher(publisher)
    if not text:
        return False
    pats = patterns if patterns is not None else DEFAULT_TRUSTED_PUBLISHER_PATTERNS
    for pat in pats:
        p = normalize_publisher(pat)
        if p and p in text:
            return True
    return False
