"""What a re-check does with findings it already has: publisher changes, withdrawals and keeping the SBOM in step.

The rule throughout: a lookup that failed must never look like a problem that went away.
"""
from __future__ import annotations

from .vulns import OSV_ECOSYSTEMS

PUBLISHED_FIELDS = ("severity", "cvss_score", "cvss_vector", "cvss_method", "fixed_versions", "recommended_version",
                    "fixed_commits", "summary", "details", "cwes", "references", "aliases", "cves", "modified")
_RANK = {"unknown": 0, "none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def queried(comp) -> bool:
    """Whether query_osv actually asks about this component (mirrors its filter)."""
    return bool(comp.extra.get("osv_commit") or
                (comp.version and (comp.ecosystem in OSV_ECOSYSTEMS or comp.extra.get("osv"))))


def match(finding: dict, fresh: list) -> dict | None:
    mine = {finding["id"], *finding.get("aliases", [])}
    return next((f for f in fresh if mine & {f["id"], *f.get("aliases", [])}), None)


def complete(finding: dict, new: dict, records: dict) -> bool:
    """All advisory records behind this finding were fetched, so its published fields can be trusted."""
    wanted = set(finding.get("osv_ids", [])) & set(new.get("osv_ids", []))
    return all(i in records for i in wanted)


def update_published(finding: dict, new: dict, now: str) -> list[dict]:
    """Copy what the publisher now says onto a stored finding; return alerts for what changed."""
    alerts = []

    def alert(kind, detail):
        alerts.append({"type": kind, "id": finding["id"], "package": finding["component_name"], "at": now,
                       "detail": detail})

    old_sev, new_sev = finding.get("severity", "unknown"), new.get("severity", "unknown")
    if new_sev == "unknown" and old_sev != "unknown":      # missing rating is not a downgrade
        new = {**new, **{k: finding.get(k) for k in ("severity", "cvss_score", "cvss_vector", "cvss_method")}}
    elif new_sev != old_sev and not finding.get("malicious"):
        way = "raised" if _RANK.get(new_sev, 0) > _RANK.get(old_sev, 0) else "lowered"
        alert("severity_changed", f"publisher {way} severity: {old_sev} → {new_sev}")
    old_fix, new_fix = finding.get("recommended_version"), new.get("recommended_version")
    if new_fix and new_fix != old_fix:
        alert("fix_changed", f"upgrade advice: {old_fix or 'no fix'} → {new_fix}")
    for key in PUBLISHED_FIELDS:
        value = new.get(key)
        if value not in (None, "", []):
            finding[key] = value
    if finding.get("malicious"):
        finding["severity"] = "critical"
    return alerts


def is_withdrawn(finding: dict, comp, ids: list, records: dict) -> str | None:
    """Reason text if the advisory no longer applies, else None. Only for OSV findings we could re-check."""
    mine = set(finding.get("osv_ids") or [])
    if not mine or finding.get("source") == "NVD" or not queried(comp):
        return None
    still = mine & set(ids)
    if not still:
        return "OSV no longer lists it for this version"
    if all(i in records and records[i].get("withdrawn") for i in still):
        return "the publisher withdrew the advisory"
    return None


def sync_bom(bom: dict, report: dict) -> dict:
    """Bring the stored CycloneDX document in line with a re-checked report."""
    refs = {c["key"]: c["purl"] for c in report["components"]}
    findings = {(refs.get(f["component"], f.get("purl")), f["id"]): f for f in report["findings"]}
    kept, seen = [], set()
    for v in bom.get("vulnerabilities", []):
        key = next(((a["ref"], v["id"]) for a in v.get("affects", []) if (a["ref"], v["id"]) in findings), None)
        if key is None:
            continue  # withdrawn
        f = findings[key]
        seen.add(key)
        if v.get("ratings"):
            rating = v["ratings"][0]
            rating["severity"] = f["severity"]
            if f.get("cvss_score") is not None:
                rating["score"] = f["cvss_score"]
            if f.get("cvss_vector") and f.get("cvss_method"):
                rating["vector"], rating["method"] = f["cvss_vector"], f["cvss_method"]
        if f.get("recommended_version"):
            v["recommendation"] = f"Upgrade {f['component_name']} to {f['recommended_version']} or later."
        for p in v.get("properties", []):
            if p["name"] == "reachlight:risk:score":
                p["value"] = str(f.get("risk"))
            elif p["name"] == "reachlight:risk:priority":
                p["value"] = str(f.get("priority"))
        kept.append(v)
    for n, (key, f) in enumerate(findings.items(), 1):
        if key in seen:
            continue
        kept.append({
            "bom-ref": f"recheck-{n}-{f['id']}", "id": f["id"],
            "ratings": [{"severity": f["severity"], "method": "other"}],
            "description": f.get("summary") or f["id"], "analysis": {"state": "in_triage", "detail": "Found by a re-check"},
            "affects": [{"ref": key[0]}],
            "properties": [{"name": "reachlight:risk:score", "value": str(f.get("risk"))},
                           {"name": "reachlight:risk:priority", "value": str(f.get("priority"))}],
        })
    bom["vulnerabilities"] = kept
    return bom
