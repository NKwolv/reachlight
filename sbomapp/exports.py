"""Other output formats: SPDX 2.3 JSON, SARIF 2.1.0 (GitHub code scanning) and a Markdown summary."""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .licenses import is_spdx_expression


def _spdx_id(s: str) -> str:
    return "SPDXRef-" + re.sub(r"[^A-Za-z0-9.\-]+", "-", s)[:120] + "-" + hashlib.sha1(s.encode(), usedforsecurity=False).hexdigest()[:8]


def to_spdx(report: dict) -> dict:
    """SPDX 2.3 JSON document of the OSS components (vulnerabilities are referenced via external refs)."""
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    root_id = "SPDXRef-RootPackage"
    pkgs = [{
        "SPDXID": root_id, "name": report["repo_name"], "versionInfo": (report.get("commit") or "")[:40] or "NOASSERTION",
        "downloadLocation": report["repo"] if report["repo"].startswith("https://") else "NOASSERTION",
        "filesAnalyzed": False, "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "CONTAINER" if report.get("kind") == "image" else "APPLICATION",
    }]
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id}]
    ids = {}
    for c in report["components"]:
        sid = _spdx_id(c["key"])
        ids[c["key"]] = sid
        lic = c.get("license")
        p = {"SPDXID": sid, "name": c["name"], "versionInfo": c.get("version") or "NOASSERTION",
             "downloadLocation": c.get("repo") or "NOASSERTION", "filesAnalyzed": False,
             "licenseConcluded": "NOASSERTION",
             "licenseDeclared": lic if lic and is_spdx_expression(lic) else ("NOASSERTION" if not lic else "LicenseRef-" + re.sub(r"[^A-Za-z0-9.\-]+", "-", lic)[:60]),
             "copyrightText": "NOASSERTION", "primaryPackagePurpose": "LIBRARY",
             "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c["purl"]}]}
        if c.get("cpe") and c.get("version"):
            p["externalRefs"].append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                      "referenceLocator": f"cpe:2.3:a:{c['cpe'][0]}:{c['cpe'][1]}:{c['version']}:*:*:*:*:*:*:*"})
        for alg, h in (c.get("hashes") or {}).items():
            p.setdefault("checksums", []).append({"algorithm": alg.replace("-", ""), "checksumValue": h})
        pkgs.append(p)
        rels.append({"spdxElementId": root_id, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": sid})
    extracted = {}
    for p in pkgs:
        if p["licenseDeclared"].startswith("LicenseRef-"):
            comp = next(c for c in report["components"] if ids.get(c["key"]) == p["SPDXID"])
            extracted[p["licenseDeclared"]] = comp["license"]
    for f in report["findings"]:
        sid = ids.get(f["component"])
        if sid:
            pk = next(p for p in pkgs if p["SPDXID"] == sid)
            ref = {"referenceCategory": "SECURITY", "referenceType": "advisory",
                   "referenceLocator": f"https://osv.dev/vulnerability/{f['osv_ids'][0]}" if f.get("osv_ids") else f"https://nvd.nist.gov/vuln/detail/{f['id']}"}
            if ref not in pk["externalRefs"]:
                pk["externalRefs"].append(ref)
    doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{report['repo_name']}-sbom",
        "documentNamespace": f"https://reachlight.local/spdx/{report['repo_name']}-{uuid.uuid4()}",
        "creationInfo": {"created": now, "creators": [f"Tool: reachlight-{__version__}"],
                         "comment": "Third-party open-source components only."},
        "packages": pkgs, "relationships": rels,
    }
    if extracted:
        doc["hasExtractedLicensingInfos"] = [{"licenseId": k, "extractedText": v, "name": v[:80]} for k, v in extracted.items()]
    return doc


def _pct(x):
    return "" if x is None else f"{x:.1%}"


SARIF_LEVEL = {"P1": "error", "P2": "error", "P3": "warning", "P4": "note"}


def to_sarif(report: dict) -> dict:
    rules, results, seen = [], [], set()
    for f in report["findings"]:
        if f["id"] not in seen:
            seen.add(f["id"])
            rules.append({
                "id": f["id"], "name": re.sub(r"[^A-Za-z0-9]", "", f["id"]),
                "shortDescription": {"text": (f.get("summary") or f["id"])[:200]},
                "fullDescription": {"text": (f.get("details") or f.get("summary") or f["id"])[:2000]},
                "helpUri": f"https://osv.dev/vulnerability/{f['osv_ids'][0]}" if f.get("osv_ids") else f"https://nvd.nist.gov/vuln/detail/{f['id']}",
                "help": {"text": f"Fixed in: {', '.join(f.get('fixed_versions') or []) or 'no fix published'}"},
                "properties": {"tags": ["security", "vulnerability", "dependency"] + [c for c in f.get("cwes", [])],
                               **({"security-severity": str(f["cvss_score"])} if f.get("cvss_score") is not None else {})},
            })
        comp = next((c for c in report["components"] if c["key"] == f["component"]), {})
        loc_file = (comp.get("files") or [comp.get("location") or "SBOM"])[0]
        r = f.get("reachability") or {}
        msg = (f"{f['component_name']} {f.get('component_version') or ''} is affected by {f['id']} ({f['severity']}, {f.get('priority')}, "
               f"risk {f.get('risk')}). Reachability: {r.get('state')} ({r.get('confidence')}). "
               + (f"Upgrade to {f['recommended_version']}." if f.get("recommended_version") else "")
               + (" Listed in CISA KEV." if f.get("kev") else "") + (" MALICIOUS PACKAGE." if f.get("malicious") else ""))
        res = {"ruleId": f["id"], "level": SARIF_LEVEL.get(f.get("priority"), "warning"), "message": {"text": msg},
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": loc_file}, "region": {"startLine": 1}}}],
               "partialFingerprints": {"reachlight/v1": hashlib.sha256(f"{f['component']}|{f['id']}".encode()).hexdigest()},
               "properties": {"priority": f.get("priority"), "risk": f.get("risk"), "epss": f.get("epss"), "reachability": r.get("state")}}
        rel = [{"id": i, "physicalLocation": {"artifactLocation": {"uri": e["file"]}, "region": {"startLine": max(1, int(e.get("line") or 1))}},
                "message": {"text": f"Reachability evidence: {e.get('code', '')[:120]}"}} for i, e in enumerate((r.get("evidence") or [])[:5])
               if e.get("file") and not str(e["file"]).startswith("http")]
        if rel:
            res["relatedLocations"] = rel
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Reachlight", "version": __version__, "informationUri": "https://osv.dev",
                                          "rules": rules}}, "results": results}]}


def to_markdown(report: dict, verdict: dict | None = None) -> str:
    s = report["summary"]
    lines = [f"## Reachlight: {report['repo_name']}", ""]
    if verdict is not None:
        lines += [("✅ **Policy passed**" if verdict["passed"] else f"❌ **Policy failed**: {len(verdict['violations'])} violation(s)"), ""]
    lines += ["| OSS components | Vulnerabilities | P1 | P2 | Reachable | KEV | Malicious |", "|---|---|---|---|---|---|---|",
              f"| {s['components']} | {s['unique_vulns']} | {s['by_priority']['P1']} | {s['by_priority']['P2']} | "
              f"{s['by_reachability'].get('reachable', 0)} | {s['kev']} | {s.get('malicious', 0)} |", ""]
    if verdict and verdict["violations"]:
        lines += ["### Violations", "", "| Finding | Package | Severity | Reachability | Why | Fix |", "|---|---|---|---|---|---|"]
        for v in verdict["violations"][:50]:
            lines.append(f"| {v['id']} | {v['package']} {v.get('version') or ''} | {v['severity']} | {v['reachability']} | "
                         f"{', '.join(v['reasons'])} | {v.get('fix') or '-'} |")
        lines.append("")
    top = report["findings"][:10]
    if top:
        lines += ["### Top risks", "", "| Priority | Finding | Package | Severity | EPSS | Reachability |", "|---|---|---|---|---|---|"]
        for f in top:
            lines.append(f"| {f['priority']} | {f['id']}{' (KEV)' if f.get('kev') else ''} | {f['component_name']} {f.get('component_version') or ''} | "
                         f"{f['severity']} | {_pct(f.get('epss'))} | {(f.get('reachability') or {}).get('state')} |")
    return "\n".join(lines) + "\n"
