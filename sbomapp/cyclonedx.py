"""CycloneDX 1.6 JSON document builder."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .licenses import is_spdx_expression

P = "reachlight"  # property namespace


def _prop(name, value):
    return {"name": f"{P}:{name}", "value": str(value)}


def _licenses(lic):
    if not lic:
        return None
    if is_spdx_expression(lic):
        return [{"expression": lic}]
    return [{"license": {"name": lic[:250]}}]


def _name_group(c):
    if c.ecosystem == "Maven":
        g, _, a = c.name.partition(":")
        return g, a
    if c.ecosystem == "npm" and c.name.startswith("@") and "/" in c.name:
        g, _, a = c.name.partition("/")
        return g, a
    if c.ecosystem == "Packagist":
        g, _, a = c.name.partition("/")
        return g, a
    if c.ecosystem == "SwiftURL":
        g, _, a = c.name.rpartition("/")
        return g, a
    return None, c.name


def _analysis(r):
    state = r.get("state")
    detail = f"[{state}, confidence {r.get('confidence')}] {r.get('reason', '')}"
    if r.get("evidence"):
        ev = r["evidence"][0]
        detail += f" (e.g. {ev['file']}:{ev['line']})"
    if state == "reachable":
        return {"state": "exploitable", "detail": detail}
    if state == "not_reachable":
        return {"state": "not_affected", "justification": "code_not_reachable", "detail": detail}
    return {"state": "in_triage", "detail": detail}


def _vuln_source(vid):
    if vid.startswith("CVE-"):
        return {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{vid}"}
    if vid.startswith("GHSA-"):
        return {"name": "GitHub Advisories", "url": f"https://github.com/advisories/{vid}"}
    return {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vid}"}


def build_bom(meta: dict, components: dict, findings_by_comp: dict, excluded: list) -> dict:
    refs = {k: c.purl for k, c in components.items()}
    comps_out = []
    for k, c in sorted(components.items(), key=lambda kv: (kv[1].ecosystem, kv[1].name.lower(), kv[1].version or "")):
        group, name = _name_group(c)
        item = {"type": "library", "bom-ref": refs[k], "name": name}
        if group:
            item["group"] = group
        if c.version:
            item["version"] = c.version
        item["purl"] = c.purl
        x = c.extra
        if x.get("hashes"):
            item["hashes"] = [{"alg": alg, "content": h} for alg, h in x["hashes"].items()]
        if x.get("repo"):
            item["externalReferences"] = [{"type": "vcs", "url": x["repo"]}]
        if x.get("cpe") and c.version and not x.get("cpe_guessed"):
            item["cpe"] = f"cpe:2.3:a:{x['cpe'][0]}:{x['cpe'][1]}:{c.version}:*:*:*:*:*:*:*"
        if x.get("technique"):
            conf = float(x.get("confidence", 0.5))
            item["evidence"] = {"identity": [{"field": "purl", "confidence": conf, "methods": [
                {"technique": x["technique"], "confidence": conf, "value": x.get("detection", "")[:250]}]}]}
            loc = x.get("location") or (sorted(c.files)[0] if c.files else None)
            if loc:
                item["evidence"]["occurrences"] = [{"location": loc}]
        item["scope"] = "optional" if c.dev else "required"
        lic = _licenses(c.license)
        if lic:
            item["licenses"] = lic
        r = getattr(c, "reachability", {}) or {}
        props = [_prop("ecosystem", c.ecosystem),
                 _prop("dependency", "direct" if c.direct else ("transitive" if c.direct is False else "unknown")),
                 _prop("license:class", getattr(c, "license_class", "unknown")),
                 _prop("reachability", r.get("state", "unknown")),
                 _prop("reachability:confidence", r.get("confidence", "low"))]
        if r.get("via"):
            props.append(_prop("reachability:via", " > ".join(r["via"])))
        if c.version_spec and not c.version:
            props.append(_prop("version:declared-range", c.version_spec))
        agg = getattr(c, "epss_aggregate", None)
        if agg is not None:
            props.append(_prop("epss:aggregate", f"{agg:.5f}"))
        if c.extra.get("same_org"):
            props.append(_prop("same-organisation", "true"))
        for k in ("detection", "commit", "tag", "embedded_in"):
            if c.extra.get(k):
                props.append(_prop(k if k != "detection" else "detection:method", c.extra[k]))
        if c.extra.get("cpe_guessed"):
            props.append(_prop("cpe:guessed", f"{c.extra['cpe'][0]}:{c.extra['cpe'][1]}"))
        for f in sorted(c.files)[:10]:
            props.append(_prop("manifest", f))
        item["properties"] = props
        comps_out.append(item)

    direct = [refs[k] for k, c in components.items() if c.direct]
    if not direct:
        children = {d for c in components.values() for d in c.deps}
        direct = [refs[k] for k in components if k not in children]
    deps_out = [{"ref": "root-application", "dependsOn": sorted(set(direct))}]
    for k, c in components.items():
        deps_out.append({"ref": refs[k], "dependsOn": sorted({refs[d] for d in c.deps if d in refs})})

    vulns_out, n = [], 0
    for k, findings in findings_by_comp.items():
        if k not in components:
            continue
        c = components[k]
        for f in findings:
            n += 1
            v = {"bom-ref": f"vuln-{n}-{f['id']}", "id": f["id"], "source": _vuln_source(f["id"])}
            others = [a for a in f["aliases"] if a != f["id"]]
            if others:
                v["references"] = [{"id": a, "source": _vuln_source(a)} for a in others]
            src_name = "NVD" if f.get("source") == "NVD" else "OSV / " + _vuln_source(f["id"])["name"]
            rating = {"source": {"name": src_name}, "severity": f["severity"]}
            if f.get("cvss_score") is not None:
                rating["score"] = f["cvss_score"]
            if f.get("cvss_method"):
                rating["method"] = f["cvss_method"]
                rating["vector"] = f["cvss_vector"]
            else:
                rating["method"] = "other"
            v["ratings"] = [rating]
            cwes = [int(m.group(1)) for cw in f.get("cwes") or [] if (m := re.match(r"CWE-(\d+)", cw))]
            if cwes:
                v["cwes"] = cwes
            if f.get("summary"):
                v["description"] = f["summary"]
            if f.get("details"):
                v["detail"] = f["details"]
            if f.get("recommended_version"):
                v["recommendation"] = f"Upgrade {c.name} from {c.version} to {f['recommended_version']} or later."
            elif f.get("fixed_versions"):
                v["recommendation"] = f"Fixed in: {', '.join(f['fixed_versions'][:5])}"
            elif f.get("fixed_commits"):
                v["recommendation"] = f"Fixed upstream in commit {f['fixed_commits'][0][:12]}; update {c.name} to a release containing it."
            else:
                v["recommendation"] = "No fixed version published; consider mitigation or replacement."
            if f.get("references"):
                v["advisories"] = [{"url": r["url"]} for r in f["references"][:10]]
            if f.get("published"):
                v["published"] = f["published"]
            if f.get("modified"):
                v["updated"] = f["modified"]
            v["analysis"] = _analysis(f.get("reachability") or {})
            v["affects"] = [{"ref": refs[k], "versions": [{"version": c.version, "status": "affected"}]}]
            props = []
            if f.get("epss") is not None:
                props += [_prop("epss:score", f"{f['epss']:.5f}"), _prop("epss:percentile", f"{f['epss_percentile']:.5f}"),
                          _prop("epss:date", f.get("epss_date"))]
            if f.get("kev"):
                props += [_prop("cisa-kev", "true"), _prop("cisa-kev:dateAdded", f["kev"].get("dateAdded")),
                          _prop("cisa-kev:ransomware", f["kev"].get("ransomware"))]
            if f.get("match"):
                props.append(_prop("match", f["match"]))
            r = f.get("reachability") or {}
            props += [_prop("reachability", r.get("state")), _prop("reachability:confidence", r.get("confidence")),
                      _prop("risk:score", f.get("risk")), _prop("risk:priority", f.get("priority"))]
            for ev in (r.get("evidence") or [])[:5]:
                props.append(_prop("reachability:evidence", f"{ev['file']}:{ev['line']}"))
            v["properties"] = props
            vulns_out.append(v)

    root = {"type": "application", "bom-ref": "root-application", "name": meta["repo_name"],
            "version": meta.get("commit", "")[:12] or "unknown",
            "externalReferences": [{"type": "vcs", "url": meta["repo"]}]}
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "lifecycles": [{"phase": "pre-build"}],
            "tools": {"components": [{"type": "application", "name": "reachlight", "version": __version__}],
                      "services": [{"name": "OSV.dev", "endpoints": ["https://api.osv.dev"]},
                                   {"name": "FIRST EPSS", "endpoints": ["https://api.first.org/data/v1/epss"]},
                                   {"name": "CISA KEV", "endpoints": ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]},
                                   {"name": "deps.dev", "endpoints": ["https://api.deps.dev"]}]},
            "component": root,
            "properties": [_prop("scope", "third-party open-source components only"),
                           _prop("commit", meta.get("commit", "")), _prop("ref", meta.get("ref", "")),
                           _prop("include-dev", meta["options"].get("include_dev")),
                           _prop("excluded-count", len(excluded)),
                           _prop("epss:repository-aggregate", f"{meta.get('epss_repo', 0):.5f}")],
        },
        "components": comps_out,
        "dependencies": deps_out,
        "vulnerabilities": vulns_out,
    }
