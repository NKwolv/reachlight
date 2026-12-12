"""Licence lookup (deps.dev) and open-source classification of SPDX expressions."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from .util import HttpError, cache_get, cache_put, http_json, pep503

DEPSDEV_SYSTEM = {"npm": "NPM", "PyPI": "PYPI", "Go": "GO", "crates.io": "CARGO", "RubyGems": "RUBYGEMS",
                  "Maven": "MAVEN", "NuGet": "NUGET"}

# OSI-approved licences plus widely accepted free/public-domain licences (FSF-free, CC0, etc.).
OSS_IDS = {s.lower() for s in """
0BSD AAL AFL-1.1 AFL-1.2 AFL-2.0 AFL-2.1 AFL-3.0 AGPL-3.0 AGPL-3.0-only AGPL-3.0-or-later Apache-1.0 Apache-1.1
Apache-2.0 APSL-2.0 Artistic-1.0 Artistic-1.0-Perl Artistic-2.0 BlueOak-1.0.0 BSD-1-Clause BSD-2-Clause
BSD-2-Clause-Patent BSD-2-Clause-FreeBSD BSD-3-Clause BSD-3-Clause-Clear BSD-3-Clause-LBNL BSD-4-Clause BSL-1.0
CAL-1.0 CC0-1.0 CC-BY-3.0 CC-BY-4.0 CC-BY-SA-4.0 CDDL-1.0 CDDL-1.1 CECILL-2.1 CPAL-1.0 CPL-1.0 curl ECL-2.0
EFL-2.0 EPL-1.0 EPL-2.0 EUPL-1.1 EUPL-1.2 FSFAP GPL-2.0 GPL-2.0-only GPL-2.0-or-later GPL-3.0 GPL-3.0-only
GPL-3.0-or-later HPND ICU IJG IPA ISC LGPL-2.0 LGPL-2.0-only LGPL-2.0-or-later LGPL-2.1 LGPL-2.1-only
LGPL-2.1-or-later LGPL-3.0 LGPL-3.0-only LGPL-3.0-or-later LiLiQ-P-1.1 LPL-1.02 LPPL-1.3c MirOS MIT MIT-0
MIT-CMU MIT-Modern-Variant MPL-1.0 MPL-1.1 MPL-2.0 MPL-2.0-no-copyleft-exception MS-PL MS-RL MulanPSL-2.0 NCSA
NTP OFL-1.1 OLDAP-2.8 OpenSSL OSL-3.0 PHP-3.0 PHP-3.01 PostgreSQL PSF-2.0 Python-2.0 Python-2.0.1 Ruby
Unicode-3.0 Unicode-DFS-2015 Unicode-DFS-2016 Unlicense UPL-1.0 Vim W3C W3C-20150513 WTFPL X11 Xnet Zlib
zlib-acknowledgement ZPL-2.0 ZPL-2.1 BSD-Source-Code ISC-Veillard
FTL Libpng libpng-2.0 blessing libtiff bzip2-1.0.6 SSLeay-standalone
""".split()}
NON_OSS_IDS = {s.lower() for s in """
SSPL-1.0 BUSL-1.1 Elastic-2.0 Commons-Clause CC-BY-NC-1.0 CC-BY-NC-2.0 CC-BY-NC-3.0 CC-BY-NC-4.0
CC-BY-NC-SA-4.0 CC-BY-NC-ND-4.0 CC-BY-ND-4.0 PolyForm-Noncommercial-1.0.0 PolyForm-Small-Business-1.0.0
Confluent-Community-1.0 UNLICENSED Proprietary LicenseRef-Proprietary JSON
""".split()}
_FREE_TEXT = [
    (r"\bmit\b", "MIT"), (r"apache[\s-]*(license)?[\s,-]*(version\s*)?2", "Apache-2.0"), (r"\bapache\b", "Apache-2.0"),
    (r"\bbsd\b.*\b3\b|new bsd|modified bsd", "BSD-3-Clause"), (r"\bbsd\b.*\b2\b|simplified bsd", "BSD-2-Clause"),
    (r"\bbsd\b", "BSD-3-Clause"), (r"\bisc\b", "ISC"), (r"mozilla|\bmpl\b", "MPL-2.0"),
    (r"lesser general public|\blgpl", "LGPL-3.0"), (r"affero|\bagpl", "AGPL-3.0"),
    (r"general public license|\bgpl", "GPL-3.0"), (r"python software foundation|\bpsf\b", "PSF-2.0"),
    (r"eclipse public", "EPL-2.0"), (r"unlicense", "Unlicense"), (r"public domain|cc0", "CC0-1.0"),
    (r"\bzlib\b", "Zlib"), (r"boost", "BSL-1.0"),
]


def _classify_id(tok: str) -> str:
    t = tok.strip().strip("()").lower().rstrip("+")
    if t in OSS_IDS:
        return "oss"
    if t in NON_OSS_IDS or any(w in t for w in ("proprietary", "noncommercial", "non-commercial")):
        return "non-oss"
    return "unknown"


def is_spdx_expression(expr: str | None) -> bool:
    if not expr:
        return False
    toks = [p for p in re.split(r"[\s()]+", expr) if p]
    return bool(toks) and all(
        p.lower().rstrip("+") in OSS_IDS | NON_OSS_IDS or p.upper() in ("AND", "OR", "WITH")
        or p.startswith("LicenseRef-") or (i > 0 and toks[i - 1].upper() == "WITH")
        for i, p in enumerate(toks))


def normalize_license(raw: str | None) -> str | None:
    if not raw:
        return None
    raw = re.sub(r"\s+", " ", raw.strip())
    return raw or None


def classify(expr: str | None) -> str:
    """'oss' | 'non-oss' | 'unknown'. SPDX expressions: AND binds tighter than OR.
    Free-text licence names (common in PyPI/Maven metadata) fall back to keyword matching."""
    if not expr:
        return "unknown"
    e = re.sub(r"\s+WITH\s+\S+", "", expr, flags=re.I).replace("(", " ").replace(")", " ")
    groups = []
    for alt in re.split(r"\s+OR\s+|\s*/\s*|\s*;\s*", e, flags=re.I):
        parts = [_classify_id(p) for p in re.split(r"\s+AND\s+", alt, flags=re.I) if p.strip()]
        if not parts:
            continue
        if all(p == "oss" for p in parts):
            groups.append("oss")
        elif any(p == "non-oss" for p in parts):
            groups.append("non-oss")
        else:
            groups.append("unknown")
    if "oss" in groups:
        return "oss"
    if groups and all(g == "non-oss" for g in groups):
        return "non-oss"
    low = expr.lower()
    if any(w in low for w in ("non-standard", "noncommercial", "non-commercial", "proprietary", "all rights reserved")):
        return "non-oss" if "non-standard" not in low else "unknown"
    if not is_spdx_expression(expr) and any(re.search(pat, low) for pat, _ in _FREE_TEXT):
        return "oss"
    return "unknown"


def _depsdev_name(c) -> str:
    return pep503(c.name) if c.ecosystem == "PyPI" else c.name


def fetch_license(c) -> str | None:
    system = DEPSDEV_SYSTEM.get(c.ecosystem)
    if not system or not c.version:
        return None
    key = f"{system}|{_depsdev_name(c)}|{c.version}"
    cached = cache_get("depsdev", key, 30 * 86400)
    if cached is not None:
        return cached.get("license")
    url = (f"https://api.deps.dev/v3/systems/{system}/packages/{quote(_depsdev_name(c), safe='')}"
           f"/versions/{quote(c.version, safe='')}")
    try:
        data = http_json(url, retries=2, timeout=20)
    except HttpError:
        return None
    lic = None
    if data:
        lics = [l for l in data.get("licenses") or [] if l]
        lic = " AND ".join(f"({l})" if " " in l else l for l in lics) if len(lics) > 1 else (lics[0] if lics else None)
    cache_put("depsdev", key, {"license": lic})
    return lic


def enrich_licenses(components, lookup: bool, log=lambda m: None):
    todo = [c for c in components if not c.license and lookup]
    if todo:
        log(f"Looking up licences for {len(todo)} components on deps.dev")
        with ThreadPoolExecutor(max_workers=16) as pool:
            for c, lic in zip(todo, pool.map(fetch_license, todo)):
                c.license = lic
    for c in components:
        c.license = normalize_license(c.license)
