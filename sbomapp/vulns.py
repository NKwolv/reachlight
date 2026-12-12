"""Vulnerability enrichment: OSV.dev (CVE/GHSA details), CISA KEV, FIRST EPSS."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from .cvss import cvss3_score, severity_from_score
from .util import HttpError, cache_get, cache_put, http_json, os_version_key, pep503, version_key

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_ECOSYSTEMS = {"npm", "PyPI", "Go", "crates.io", "RubyGems", "Packagist", "Maven", "NuGet", "Pub", "SwiftURL", "Hex",
                  "ConanCenter"}
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={}"

_QUAL = {"critical": 9.5, "high": 8.0, "moderate": 5.5, "medium": 5.5, "low": 2.5}
_FILE_EXT = {"js", "mjs", "cjs", "ts", "tsx", "py", "json", "yml", "yaml", "xml", "md", "txt", "html", "php", "rb",
             "go", "java", "toml", "lock", "cfg", "ini", "c", "h", "rs", "cs", "jar", "zip", "gz", "sh", "exe", "dll"}


# ----------------------------------------------------------------------------- OSV
def _osv_name(c):
    return pep503(c.name) if c.ecosystem == "PyPI" else c.name


def query_osv(components, log) -> dict[str, list[str]]:
    """component key -> list of OSV ids."""
    comps = [c for c in components if c.extra.get("osv_commit") or
             (c.version and (c.ecosystem in OSV_ECOSYSTEMS or c.extra.get("osv")))]
    out: dict[str, list[str]] = {}
    for i in range(0, len(comps), 500):
        chunk = comps[i:i + 500]
        queries = [{"commit": c.extra["osv_commit"]} if c.extra.get("osv_commit") else
                   {"package": {"name": _osv_name(c), "ecosystem": c.ecosystem}, "version": c.version} for c in chunk]
        res = http_json(OSV_BATCH, {"queries": queries}, timeout=90)
        for c, q, r in zip(chunk, queries, (res or {}).get("results", [])):
            ids = [v["id"] for v in r.get("vulns") or []]
            token = r.get("next_page_token")
            while token:
                more = http_json(OSV_BATCH, {"queries": [{**q, "page_token": token}]}, timeout=90)
                rr = (more or {}).get("results", [{}])[0]
                ids += [v["id"] for v in rr.get("vulns") or []]
                token = rr.get("next_page_token")
            if ids:
                out[c.key] = sorted(set(ids))
        log(f"OSV: queried {min(i + 500, len(comps))}/{len(comps)} pinned components")
    return out


def fetch_osv_record(vid: str):
    cached = cache_get("osv", vid, 86400)
    if cached is not None:
        return cached
    rec = http_json(OSV_VULN.format(vid), timeout=30)
    if rec:
        cache_put("osv", vid, rec)
    return rec


def fetch_records(ids, log) -> dict:
    ids = sorted(set(ids))
    log(f"OSV: fetching details for {len(ids)} advisories")
    records = {}

    def get(vid):
        try:
            return vid, fetch_osv_record(vid)
        except HttpError as e:
            log(f"  warning: {e}")
            return vid, None
    with ThreadPoolExecutor(max_workers=12) as pool:
        for vid, rec in pool.map(get, ids):
            if rec:
                records[vid] = rec
    return records


def _text_symbols(text: str, pkg_name: str):
    found = []
    for m in re.finditer(r"`([A-Za-z_$][\w$]*(?:(?:\.|#|::)[A-Za-z_$][\w$]*)*)(\(\))?`", text or ""):
        tok, call = m.group(1), m.group(2)
        last = re.split(r"\.|#|::", tok)[-1]
        if not (call or re.search(r"\.|#|::", tok)) or last.lower() in _FILE_EXT or len(tok) > 80:
            continue
        if tok.lower() in (pkg_name.lower(), pkg_name.lower().replace("-", "_")) or len(last) < 3:
            continue
        if re.search(r"safe|secure|sanitiz|escape", last, re.I):  # usually the recommended fix, not the flaw
            continue
        if tok not in found:
            found.append(tok)
    return found[:12]


def _matches(affected, c) -> bool:
    if c.extra.get("osv_commit"):  # commit queries: OSV already matched the repo + commit
        return True
    pkg = affected.get("package") or {}
    if c.extra.get("os_package"):  # OS advisories list every release; only ours counts
        return pkg.get("ecosystem", "") == c.ecosystem and pkg.get("name", "") == c.name
    if pkg.get("ecosystem", "").split(":")[0] != c.ecosystem.split(":")[0]:
        return False
    n = pkg.get("name", "")
    if c.ecosystem == "PyPI":
        return pep503(n) == pep503(c.name)
    if c.ecosystem in ("NuGet", "Packagist", "SwiftURL", "Hex", "Pub"):
        return n.lower() == c.name.lower()
    return n == c.name


def _norm_repo(u: str) -> str:
    return re.sub(r"^(https?://|git://)", "", (u or "").lower()).removesuffix(".git").rstrip("/")


def _tag_affected(rec, c) -> bool:
    """For commit-based matches: when OSV enumerates the affected tags of our upstream repo and our tag
    isn't among them, the commit match is a release-branch artefact, so drop it."""
    tag, repo = c.extra.get("tag"), _norm_repo(c.extra.get("repo", ""))
    if not (c.extra.get("osv_commit") and tag and repo):
        return True
    listed = None
    for a in rec.get("affected") or []:
        if any(r.get("type") == "GIT" and _norm_repo(r.get("repo", "")) == repo for r in a.get("ranges") or []):
            if a.get("versions"):
                listed = (listed or set()) | set(a["versions"])
    return listed is None or tag in listed


def build_findings(c, ids, records) -> list[dict]:
    recs = [records[i] for i in ids if i in records and _tag_affected(records[i], c)]
    # Group advisories describing the same flaw (aliases) so GHSA/PYSEC/CVE twins become one finding.
    parent = {r["id"]: r["id"] for r in recs}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    alias_owner = {}
    linked = (lambda r: (r.get("aliases") or []) + (r.get("upstream") or [])) if c.extra.get("os_package") else \
        (lambda r: r.get("aliases") or [])
    for r in recs:
        for a in [r["id"], *linked(r)]:
            if a in alias_owner:
                parent[find(r["id"])] = find(alias_owner[a])
            else:
                alias_owner[a] = r["id"]
    groups: dict[str, list] = {}
    for r in recs:
        groups.setdefault(find(r["id"]), []).append(r)

    findings = []
    for grp in groups.values():
        if all(r.get("withdrawn") for r in grp):
            continue
        all_ids = sorted({x for r in grp for x in [r["id"], *linked(r)]})
        cves = [x for x in all_ids if x.startswith("CVE-")]
        ghsa = [x for x in all_ids if x.startswith("GHSA-")]
        primary = cves[0] if cves else (ghsa[0] if ghsa else grp[0]["id"])
        # Prefer the richest text (GHSA usually has the best summary/details).
        best = max(grp, key=lambda r: (r["id"].startswith("GHSA-"), len(r.get("details") or "")))
        vectors, qual, cwes, refs, fixed, symbols, fixed_commits = [], [], set(), [], set(), [], set()
        published = min((r.get("published") for r in grp if r.get("published")), default=None)
        modified = max((r.get("modified") for r in grp if r.get("modified")), default=None)
        for r in grp:
            sev_entries = list(r.get("severity") or [])
            for a in r.get("affected") or []:
                if _matches(a, c):
                    sev_entries += a.get("severity") or []
                    for rng in a.get("ranges") or []:
                        for ev in rng.get("events") or []:
                            if "fixed" in ev and re.fullmatch(r"[0-9a-f]{40}", ev["fixed"]):
                                fixed_commits.add(ev["fixed"])
                            elif "fixed" in ev:
                                fixed.add("v" + ev["fixed"].lstrip("v") if c.ecosystem == "Go" else ev["fixed"])
                    es = a.get("ecosystem_specific") or {}
                    for imp in es.get("imports") or []:
                        for s in imp.get("symbols") or []:
                            symbols.append({"symbol": s, "path": imp.get("path"), "source": "osv"})
                    for fn in es.get("affected_functions") or []:
                        symbols.append({"symbol": fn, "path": None, "source": "osv"})
            for s in sev_entries:
                if s.get("type", "").startswith("CVSS"):
                    vectors.append((s["type"], s["score"]))
            ds = r.get("database_specific") or {}
            if isinstance(ds.get("severity"), str):
                qual.append(ds["severity"].lower())
            for cw in ds.get("cwe_ids") or []:
                cwes.add(cw)
            for ref in r.get("references") or []:
                if ref.get("url") and ref["url"] not in (x["url"] for x in refs):
                    refs.append({"type": ref.get("type", "WEB"), "url": ref["url"]})
        if not any(s["source"] == "osv" for s in symbols):
            for t in _text_symbols(f"{best.get('summary', '')}\n{best.get('details', '')}", c.name):
                symbols.append({"symbol": t, "path": None, "source": "advisory-text"})
        # Score: highest CVSS v3 we can compute; keep v4 vector for reference.
        score, vector, method = None, None, None
        for typ, vec in vectors:
            if typ == "CVSS_V3" or vec.startswith("CVSS:3"):
                s = cvss3_score(vec)
                if s is not None and (score is None or s > score):
                    score, vector, method = s, vec, "CVSSv31" if vec.startswith("CVSS:3.1") else "CVSSv3"
        v4 = next((vec for typ, vec in vectors if vec.startswith("CVSS:4")), None)
        severity = severity_from_score(score) if score is not None else None
        if severity is None and qual:
            q = max(qual, key=lambda x: _QUAL.get(x, 0))
            severity = "medium" if q == "moderate" else (q if q in _QUAL else "unknown")
        if not vector and v4:
            vector, method = v4, "CVSSv4"
        vk = os_version_key if c.extra.get("os_package") else version_key
        fixes = sorted(fixed, key=vk)
        cur = vk(c.version or "")
        recommended = next((f for f in fixes if vk(f) > cur), None)
        uniq_sym, seen = [], set()
        for s in symbols:
            k = (s["symbol"], s["path"])
            if k not in seen:
                seen.add(k)
                uniq_sym.append(s)
        findings.append({
            "id": primary, "osv_ids": sorted(r["id"] for r in grp), "aliases": all_ids, "cves": cves,
            "summary": (best.get("summary") or "").strip() or (best.get("details") or "").strip().split("\n")[0][:200],
            "details": (best.get("details") or "").strip()[:4000],
            "published": published, "modified": modified,
            "cwes": sorted(cwes), "cvss_score": score, "cvss_vector": vector, "cvss_method": method,
            "severity": severity or "unknown",
            "fixed_versions": fixes, "recommended_version": recommended, "fixed_commits": sorted(fixed_commits)[:5],
            "references": refs[:15], "symbols": uniq_sym[:40],
            "epss": None, "epss_percentile": None, "epss_date": None, "kev": None,
        })
    return findings


# ----------------------------------------------------------------------------- KEV
def load_kev(log) -> dict:
    cached = cache_get("kev", "catalog", 12 * 3600)
    if cached is None:
        try:
            data = http_json(KEV_URL, timeout=60)
            cached = {v["cveID"]: {"dateAdded": v.get("dateAdded"), "dueDate": v.get("dueDate"),
                                   "ransomware": v.get("knownRansomwareCampaignUse"),
                                   "action": v.get("requiredAction"), "name": v.get("vulnerabilityName")}
                      for v in (data or {}).get("vulnerabilities", [])}
            cache_put("kev", "catalog", cached)
        except HttpError as e:
            log(f"warning: CISA KEV unavailable ({e}); continuing without it")
            return {}
    log(f"CISA KEV catalogue: {len(cached)} known-exploited CVEs")
    return cached


# ----------------------------------------------------------------------------- EPSS
def load_epss(cves, log) -> dict:
    cves = sorted(set(cves))
    result, todo = {}, []
    for cve in cves:
        hit = cache_get("epss", cve, 86400)
        if hit is not None:
            result[cve] = hit
        else:
            todo.append(cve)
    for i in range(0, len(todo), 80):
        chunk = todo[i:i + 80]
        try:
            data = http_json(EPSS_URL.format(",".join(chunk)), timeout=45)
        except HttpError as e:
            log(f"warning: EPSS lookup failed ({e})")
            continue
        got = {d["cve"]: {"epss": float(d["epss"]), "percentile": float(d["percentile"]), "date": d.get("date")}
               for d in (data or {}).get("data", [])}
        for cve in chunk:
            val = got.get(cve, {"epss": None, "percentile": None, "date": None})
            cache_put("epss", cve, val)
            result[cve] = val
    log(f"EPSS: scores for {sum(1 for v in result.values() if v.get('epss') is not None)}/{len(cves)} CVEs")
    return result


def combine_probabilities(ps) -> float:
    """P(at least one exploited) assuming independence: 1 - prod(1 - p)."""
    prod = 1.0
    for p in ps:
        if p:
            prod *= (1 - p)
    return 1 - prod


def fill_severity_from_cves(findings_by_comp, log):
    """Distro advisories (DSA/DLA/USN...) often carry no CVSS; borrow it from the linked CVE's OSV record."""
    need = {f["cves"][0]: f for fs in findings_by_comp.values() for f in fs
            if f.get("severity") == "unknown" and f.get("cves") and f.get("cvss_score") is None}
    if not need:
        return
    recs = fetch_records(set(need), lambda m: None)
    filled = 0
    for fs in findings_by_comp.values():
        for f in fs:
            if f.get("severity") != "unknown" or not f.get("cves"):
                continue
            rec = recs.get(f["cves"][0])
            if not rec:
                continue
            best = None
            for sv in rec.get("severity") or []:
                if sv.get("score", "").startswith("CVSS:3"):
                    sc = cvss3_score(sv["score"])
                    if sc is not None and (best is None or sc > best[0]):
                        best = (sc, sv["score"])
            if best:
                f["cvss_score"], f["cvss_vector"], f["cvss_method"] = best[0], best[1], "CVSSv31" if best[1].startswith("CVSS:3.1") else "CVSSv3"
                f["severity"] = severity_from_score(best[0])
                filled += 1
    if filled:
        log(f"Severity filled from linked CVE records for {filled} distro advisories")
