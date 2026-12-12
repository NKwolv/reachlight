"""NVD (CPE-based) vulnerability lookup for components OSV can't cover: native binaries,
vcpkg/Conan packages without a resolvable upstream commit.

Uses the NVD 2.0 API with `cpeName` (which evaluates version ranges) and keeps only CVEs where our
vendor:product is itself marked vulnerable, not merely the platform it runs on.
Without an API key NVD allows ~5 requests per 30 s; set NVD_API_KEY to go ~10x faster.
"""
from __future__ import annotations

import os
import re
import threading
import time
from urllib.parse import quote

from .cvss import severity_from_score
from .util import HttpError, cache_get, cache_put, http_json, version_key

API = "https://services.nvd.nist.gov/rest/json"
_lock = threading.Lock()
_last = [0.0]


def api_key() -> str | None:
    return os.environ.get("NVD_API_KEY") or None


def _get(url):
    key = api_key()
    gap = 0.7 if key else 6.2
    with _lock:
        wait = _last[0] + gap - time.time()
        if wait > 0:
            time.sleep(wait)
        _last[0] = time.time()
    return http_json(url, headers={"apiKey": key} if key else None, timeout=60, retries=3)


def cpe_for_keyword(keyword: str, vendor_hint: str | None = None):
    """Best (vendor, product) for a product keyword, from the CPE dictionary."""
    kw = re.sub(r"[^a-z0-9]+", "_", keyword.lower()).strip("_")
    if len(kw) < 3:
        return None
    hit = cache_get("nvdcpe", kw, 7 * 86400)
    if hit is not None:
        return tuple(hit["cpe"]) if hit.get("cpe") else None
    try:
        d = _get(f"{API}/cpes/2.0?keywordSearch={quote(keyword)}&resultsPerPage=200")
    except HttpError:
        return None
    best, score = None, 0
    hint = re.sub(r"[^a-z0-9]+", "_", (vendor_hint or "").lower())
    for p in (d or {}).get("products") or []:
        parts = p["cpe"]["cpeName"].split(":")
        if len(parts) < 6 or parts[2] != "a":
            continue
        vendor, product = parts[3], parts[4]
        s = 3 if product == kw else (1 if kw in product else 0)
        if hint and (vendor in hint or hint.startswith(vendor)):
            s += 1
        if s > score:
            best, score = (vendor, product), s
    best = best if score >= 3 else None
    cache_put("nvdcpe", kw, {"cpe": list(best) if best else None})
    return best


def _in_range(ver, m):
    vk = version_key(ver)
    crit = m["criteria"].split(":")
    cv = crit[5] if len(crit) > 5 else "*"
    if cv not in ("*", "-"):
        return version_key(cv) == vk or cv == ver
    ok = True
    if m.get("versionStartIncluding"):
        ok &= vk >= version_key(m["versionStartIncluding"])
    if m.get("versionStartExcluding"):
        ok &= vk > version_key(m["versionStartExcluding"])
    if m.get("versionEndIncluding"):
        ok &= vk <= version_key(m["versionEndIncluding"])
    if m.get("versionEndExcluding"):
        ok &= vk < version_key(m["versionEndExcluding"])
    return ok


def cves_for(vendor: str, product: str, version: str) -> list[dict]:
    cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    hit = cache_get("nvdcves", cpe, 86400)
    if hit is not None:
        return hit
    items, start = [], 0
    while True:
        try:
            d = _get(f"{API}/cves/2.0?cpeName={quote(cpe, safe=':*')}&resultsPerPage=2000&startIndex={start}")
        except HttpError:
            return []
        if not d:
            break
        items += d.get("vulnerabilities") or []
        start += d.get("resultsPerPage", 0) or 2000
        if start >= d.get("totalResults", 0):
            break
    out = []
    for v in items:
        cve = v["cve"]
        matches = [m for cfg in cve.get("configurations") or [] for n in cfg.get("nodes") or [] for m in n.get("cpeMatch") or []]
        ours = [m for m in matches if m.get("vulnerable") and f":{vendor}:{product}:" in m["criteria"] and _in_range(version, m)]
        if not ours:
            continue  # our product is only the platform in this CVE's configuration
        metrics = cve.get("metrics") or {}
        score = vector = method = sev = None
        for k, meth in (("cvssMetricV31", "CVSSv31"), ("cvssMetricV30", "CVSSv3"), ("cvssMetricV40", "CVSSv4"), ("cvssMetricV2", "CVSSv2")):
            arr = metrics.get(k) or []
            prim = next((x for x in arr if x.get("type") == "Primary"), arr[0] if arr else None)
            if prim:
                data = prim["cvssData"]
                score, vector, method = data.get("baseScore"), data.get("vectorString"), meth
                sev = (data.get("baseSeverity") or prim.get("baseSeverity") or severity_from_score(score)).lower()
                break
        desc = next((d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
        fixes = sorted({m["versionEndExcluding"] for m in ours if m.get("versionEndExcluding")}, key=version_key)
        cwes = sorted({d["value"] for w in cve.get("weaknesses") or [] for d in w.get("description") or []
                       if d.get("value", "").startswith("CWE-")})
        out.append({
            "id": cve["id"], "osv_ids": [], "aliases": [cve["id"]], "cves": [cve["id"]], "source": "NVD",
            "summary": desc.split(". ")[0][:200], "details": desc[:4000],
            "published": cve.get("published"), "modified": cve.get("lastModified"), "cwes": cwes,
            "cvss_score": score, "cvss_vector": vector, "cvss_method": method,
            "severity": sev if sev in ("critical", "high", "medium", "low", "none") else "unknown",
            "fixed_versions": fixes, "recommended_version": next((f for f in fixes if version_key(f) > version_key(version)), None),
            "references": [{"type": r.get("source", "WEB"), "url": r["url"]} for r in (cve.get("references") or [])[:15]],
            "symbols": [], "epss": None, "epss_percentile": None, "epss_date": None, "kev": None,
        })
    cache_put("nvdcves", cpe, out)
    return out


def nvd_findings(components, findings_by_comp, log, max_components=None):
    """Add NVD findings for components with a CPE (or CPE keyword) that OSV returned nothing for."""
    cands = [c for c in components if c.version and not findings_by_comp.get(c.key)
             and (c.extra.get("cpe") or c.extra.get("cpe_keyword"))]
    if not cands:
        return 0
    limit = max_components or (200 if api_key() else 25)
    if len(cands) > limit:
        log(f"NVD: {len(cands)} candidates, checking the first {limit} (set NVD_API_KEY to raise the limit)")
        cands = sorted(cands, key=lambda c: -float(c.extra.get("confidence", 0)))[:limit]
    log(f"NVD: looking up {len(cands)} component(s) by CPE" + ("" if api_key() else " (no NVD_API_KEY: ~6 s per request)"))
    n = 0
    for c in cands:
        cpe = c.extra.get("cpe")
        guessed = False
        if not cpe:
            cpe = cpe_for_keyword(c.extra["cpe_keyword"], c.extra.get("vendor"))
            guessed = True
            if cpe:
                c.extra["cpe"] = list(cpe)
                c.extra["cpe_guessed"] = True
        if not cpe:
            continue
        fs = cves_for(cpe[0], cpe[1], c.version)
        for f in fs:
            f["match"] = "CPE keyword match (low confidence)" if guessed else "known CPE"
        if fs:
            findings_by_comp[c.key] = fs
            n += len(fs)
    log(f"NVD: {n} vulnerabilities found")
    return n
