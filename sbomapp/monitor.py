"""Continuous monitoring of stored scans, and Dependency-Track upload.

Re-check: rebuild the component list from a stored report (no clone, no build), re-query OSV, CISA KEV and EPSS,
and raise alerts for what changed since the scan:
  new_vulnerability     - a newly published advisory now affects a component
  now_known_exploited   - a finding was added to the CISA KEV catalogue
  epss_increase         - EPSS rose by >= 0.10, or crossed the 90th percentile
  severity_changed      - the publisher raised or lowered the severity
  fix_changed           - the recommended fixed version changed
  withdrawn             - the advisory was withdrawn or no longer covers this version (kept in report["withdrawn"])
The report is updated in place (new findings inherit the component's reachability) and alerts are appended.

Dependency-Track: set DTRACK_URL and DTRACK_API_KEY to upload every finished SBOM (project auto-created).
"""
from __future__ import annotations

import base64
import json
import os
import time
from datetime import datetime, timezone

from . import recheck as rc
from .nvd import nvd_findings
from .parsers import Component
from .util import HttpError, http_json
from .vulns import build_findings, fetch_records, fill_severity_from_cves, load_epss, load_kev, query_osv


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _components(report):
    comps = {}
    for c in report["components"]:
        comp = Component(c["ecosystem"], c["name"], c.get("version"))
        if c.get("commit") and c["ecosystem"] in ("Git", "Binary", "ConanCenter", "vcpkg"):
            comp.extra["osv_commit"] = c["commit"]
        if c.get("os_package"):
            comp.extra.update(os_package=True, osv=c.get("osv", True))
        if c.get("cpe"):
            comp.extra["cpe"] = c["cpe"]
        comps[c["key"]] = comp
    return comps


def recheck(report: dict, log=lambda m: None) -> list[dict]:
    from .pipeline import risk_score
    comps = _components(report)
    by_key = {c["key"]: c for c in report["components"]}
    ids = query_osv(list(comps.values()), log)
    recs = fetch_records({i for v in ids.values() for i in v}, log)
    fresh = {k: build_findings(comps[k], v, recs) for k, v in ids.items()}
    fill_severity_from_cves(fresh, log)
    from .supplychain import mark_malicious
    mark_malicious(comps, fresh, log)
    if report.get("options", {}).get("nvd_lookup", True) is not False:
        nvd_findings(list(comps.values()), fresh, log)
    existing = {(f["component"], f["id"]): f for f in report["findings"]}
    existing_alias = {(f["component"], a) for f in report["findings"] for a in f.get("aliases", [])}
    alerts, now = [], _now()

    # Withdrawals first. If nothing at all came back for a report full of findings, distrust the answer.
    had_osv = sum(1 for f in report["findings"] if f.get("osv_ids"))
    if ids or had_osv < 5:
        remaining = []
        for f in report["findings"]:
            why = rc.is_withdrawn(f, comps[f["component"]], ids.get(f["component"], []), recs)
            if why:
                report.setdefault("withdrawn", []).append({**f, "withdrawn_at": now, "withdrawn_reason": why})
                alerts.append({"type": "withdrawn", "id": f["id"], "package": f["component_name"], "at": now,
                               "detail": why})
            else:
                remaining.append(f)
        report["findings"] = remaining
    else:
        log("Re-check: OSV returned nothing at all; keeping existing findings")
    for f in report["findings"]:
        new = rc.match(f, fresh.get(f["component"], []))
        if new and rc.complete(f, new, recs):
            alerts += rc.update_published(f, new, now)
    existing = {(f["component"], f["id"]): f for f in report["findings"]}
    existing_alias = {(f["component"], a) for f in report["findings"] for a in f.get("aliases", [])}

    new_findings = []
    for k, fs in fresh.items():
        for f in fs:
            if (k, f["id"]) in existing or any((k, a) in existing_alias for a in f.get("aliases", [])):
                continue
            comp = by_key[k]
            f.update(component=k, component_name=comp["name"], component_version=comp.get("version"),
                     ecosystem=comp["ecosystem"], purl=comp["purl"], direct=comp.get("direct"), dev=comp.get("dev"),
                     reachability={**(comp.get("reachability") or {"state": "unknown", "confidence": "low"}),
                                   "reason": "Published after the check; reachability inherited from the component"},
                     first_seen=now)
            new_findings.append(f)
    all_f = report["findings"] + new_findings
    cves = {c for f in all_f for c in f.get("cves", [])}
    kev = load_kev(log) if cves else {}
    epss = load_epss(cves, log) if cves else {}
    for f in all_f:
        old_epss, old_pct, old_kev = f.get("epss"), f.get("epss_percentile"), bool(f.get("kev"))
        best = max((epss[c] for c in f.get("cves", []) if epss.get(c, {}).get("epss") is not None),
                   key=lambda e: e["epss"], default=None)
        if best:
            f["epss"], f["epss_percentile"], f["epss_date"] = best["epss"], best["percentile"], best["date"]
        k = next((kev[c] for c in f.get("cves", []) if c in kev), None)
        if k:
            f["kev"] = k
        f["risk"], f["priority"] = risk_score(f)
        if f in new_findings:
            continue
        if k and not old_kev:
            alerts.append({"type": "now_known_exploited", "id": f["id"], "package": f["component_name"], "at": now,
                           "detail": f"added to CISA KEV on {k.get('dateAdded')}"})
        if best and old_epss is not None and (best["epss"] - old_epss >= 0.10 or (old_pct or 0) < 0.9 <= best["percentile"]):
            alerts.append({"type": "epss_increase", "id": f["id"], "package": f["component_name"], "at": now,
                           "detail": f"EPSS {old_epss:.1%} → {best['epss']:.1%} (percentile {best['percentile']:.0%})"})
    for f in new_findings:
        alerts.append({"type": "new_vulnerability", "id": f["id"], "package": f["component_name"], "at": now,
                       "detail": f"{f['severity']} · {f['priority']}" + (" · KEV" if f.get("kev") else "")})
    report["findings"] = sorted(all_f, key=lambda f: -f.get("risk", 0))
    _refresh_summary(report)
    report["last_checked"] = now
    log(f"Re-check: {len(new_findings)} new finding(s), {len(alerts)} alert(s)")
    return alerts


def _refresh_summary(report):
    s = report["summary"]
    fs = report["findings"]
    s["findings"] = len(fs)
    s["unique_vulns"] = len({f["id"] for f in fs})
    s["vulnerable_components"] = len({f["component"] for f in fs})
    sev = {k: 0 for k in ("critical", "high", "medium", "low", "none", "unknown")}
    pr = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    reach = {}
    for f in fs:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        pr[f["priority"]] += 1
        st = (f.get("reachability") or {}).get("state", "unknown")
        reach[st] = reach.get(st, 0) + 1
    s.update(by_severity=sev, by_priority=pr, by_reachability=reach, kev=len({f["id"] for f in fs if f.get("kev")}),
             max_epss=max((f["epss"] for f in fs if f.get("epss") is not None), default=None),
             malicious=sum(1 for f in fs if f.get("malicious")))
    counts = {}
    for f in fs:
        counts[f["component"]] = counts.get(f["component"], 0) + 1
    order = ["critical", "high", "medium", "low", "none", "unknown"]
    for c in report["components"]:
        c["vuln_count"] = counts.get(c["key"], 0)
        mine = [f for f in fs if f["component"] == c["key"]]
        c["max_severity"] = min((f["severity"] for f in mine), key=order.index) if mine else None
        c["max_risk"] = max((f.get("risk", 0) for f in mine), default=None)


def dtrack_configured() -> bool:
    return bool(os.environ.get("DTRACK_URL") and os.environ.get("DTRACK_API_KEY"))


def push_to_dependency_track(bom: dict, project: str, version: str, log=lambda m: None) -> bool:
    if not dtrack_configured():
        return False
    url = os.environ["DTRACK_URL"].rstrip("/") + "/api/v1/bom"
    body = {"projectName": project, "projectVersion": version or "latest", "autoCreate": True,
            "bom": base64.b64encode(json.dumps(bom).encode()).decode()}
    try:
        http_json(url, body, headers={"X-Api-Key": os.environ["DTRACK_API_KEY"]}, timeout=120, retries=2)
        log(f"Uploaded SBOM to Dependency-Track project {project} {version}")
        return True
    except HttpError as e:
        log(f"warning: Dependency-Track upload failed ({e})")
        return False


def monitor_interval_hours() -> float:
    try:
        return float(os.environ.get("REACHLIGHT_MONITOR_HOURS", "24"))
    except ValueError:
        return 24.0


def due(meta_last_checked: str | None, finished: float | None) -> bool:
    hours = monitor_interval_hours()
    if hours <= 0:
        return False
    last = datetime.fromisoformat(meta_last_checked).timestamp() if meta_last_checked else (finished or 0)
    return time.time() - last >= hours * 3600
