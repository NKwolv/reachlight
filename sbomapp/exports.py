"""Other output formats: SPDX 2.3 JSON, SARIF 2.1.0 (GitHub code scanning) and a Markdown summary."""
from __future__ import annotations

import hashlib
import html
import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .licenses import is_spdx_expression
from .util import version_key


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


# Same words as the web UI; P1-P4 stay in the machine formats.
PRIORITY_LABEL = {"P1": "Act now", "P2": "Plan next", "P3": "Backlog", "P4": "Low"}


def to_summary_html(report: dict) -> str:
    """One self-contained page for people who don't read SBOMs. No scripts, no external requests."""
    def e(v):
        return html.escape(str(v if v is not None else ""), quote=True)

    def n(count, word):
        return f"{count} {word}{'' if count == 1 else 's'}"

    s, findings, ch = report["summary"], report["findings"], report.get("changes")
    p = s["by_priority"]
    if s.get("malicious") or p["P1"]:
        colour, verdict = "#b3261e", "Needs your attention now"
        line = f"{n(p['P1'], 'finding')} to act on now. Fix before you ship."
    elif p["P2"]:
        colour, verdict, line = "#9a4a00", "Some fixes to plan", f"Nothing urgent, but {n(p['P2'], 'finding')} should be scheduled soon."
    elif findings:
        colour, verdict, line = "#1d5fa8", "Mostly fine", f"Only lower-priority findings ({len(findings)})."
    else:
        colour, verdict, line = "#146c2e", "No known problems found", "That is not a guarantee of safety."

    packages = {}
    for f in findings:
        packages.setdefault(f["component"], []).append(f)
    rows = []
    for fs in sorted(packages.values(), key=lambda fs: (min(f["priority"] for f in fs), -max(f["risk"] for f in fs))):
        first = fs[0]
        target = max((f["recommended_version"] for f in fs if f.get("recommended_version")), key=version_key, default=None)
        action = ("Remove it" if any(f.get("malicious") for f in fs)
                  else f"Upgrade to {target}" if target else "No fix published yet")
        rows.append(f"<tr><td>{e(PRIORITY_LABEL[min(f['priority'] for f in fs)])}</td>"
                    f"<td><b>{e(first['component_name'])}</b> {e(first.get('component_version'))}</td>"
                    f"<td>{e(action)}</td><td>{len(fs)}</td></tr>")
    shown = 12
    table = ("<table><thead><tr><th>When</th><th>Package</th><th>Change</th><th>Findings</th></tr></thead><tbody>"
             + "".join(rows[:shown]) + "</tbody></table>"
             + (f"<p class=m>{n(len(rows) - shown, 'more package')} not shown here.</p>" if len(rows) > shown else "")
             ) if rows else "<p>Nothing to change.</p>"

    if ch:
        since = (f"<p><b>{ch['new']}</b> new &middot; <b>{len(ch['fixed'])}</b> fixed &middot; <b>{ch['open']}</b> still open, "
                 f"compared with {e((ch.get('since') or '')[:10])}.</p>"
                 + ("<p class=m>The two checks used different settings, so some differences may come from that.</p>"
                    if ch["settings_differ"] else ""))
    else:
        since = "<p>This is the first check of this project.</p>"

    counts = " &middot; ".join(f"{PRIORITY_LABEL[k]}: <b>{p[k]}</b>" for k in PRIORITY_LABEL)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(report['repo_name'])}: Reachlight summary</title>
<style>
body{{font:14px/1.5 system-ui,"Segoe UI",sans-serif;color:#161a24;background:#fff;max-width:760px;margin:0 auto;padding:28px 20px}}
h1{{font-size:20px;margin:0}} h2{{font-size:15px;margin:22px 0 6px}} .m{{color:#4b5468;font-size:12px}}
.v{{border:1px solid {colour};border-left-width:6px;border-radius:10px;padding:12px 16px;margin:16px 0}}
.v b{{font-size:17px;color:{colour}}}
table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #d9dde6;vertical-align:top;word-break:break-word}}
</style></head><body>
<h1>{e(report['repo_name'])}</h1>
<p class=m>{e(report['repo'])} &middot; commit {e((report.get('commit') or '')[:12])} &middot; checked {e(report['scanned_at'][:10])}</p>
<div class=v><b>{e(verdict)}</b><br>{e(line)}</div>
<p>{counts}</p>
<p class=m>{n(s['components'], 'open-source part')} checked &middot; {n(s['unique_vulns'], 'known issue')}</p>
<h2>Since the last check</h2>{since}
<h2>What to change</h2>{table}
<p class=m>Automated result from public data (OSV.dev, NVD, FIRST EPSS, CISA KEV). It can be incomplete or wrong; verify before acting.
Confidential: this page lists exploitable weaknesses.</p>
</body></html>
"""
