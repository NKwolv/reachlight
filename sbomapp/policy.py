"""Policy gates for CI: decide pass/fail from a Reachlight report.

Policy file (JSON):
{
  "fail_on": {
    "priorities": ["P1"],              // any finding at these priorities fails the build
    "kev": "live",                     // "any" | "live" (reachable/imported/transitive/unknown) | "off"
    "malicious": true,                 // any OpenSSF malicious-package match
    "reachable_severity": "high",      // reachable findings at or above this severity ("off" to disable)
    "min_risk": null,                  // any finding with risk >= N
    "epss_live": null,                 // live findings with EPSS >= p (0..1)
    "non_oss_licence": false,          // components excluded for a non-OSS licence
    "typosquat": false,                // possible typosquats
    "ai_risk": "off",                  // AI-BOM risks at this level or above: "high" | "medium" | "low" | "off"
    "secrets": false,                  // committed credentials outside test folders
    "include_test_only": false         // count findings only used from tests
  },
  "ignore": [
    {"id": "CVE-2021-23337", "package": "lodash", "reason": "not exposed", "expires": "2027-03-31"}
  ]
}
"""
from __future__ import annotations

import json
from datetime import date

DEFAULT_POLICY = {
    "fail_on": {"priorities": ["P1"], "kev": "live", "malicious": True, "reachable_severity": "off",
                "min_risk": None, "epss_live": None, "non_oss_licence": False, "typosquat": False, "include_test_only": False,
                "ai_risk": "off", "secrets": False},
    "ignore": [],
}
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "unknown": 0}
LIVE = {"reachable", "imported", "transitive", "unknown"}


def load_policy(path: str | None) -> dict:
    pol = json.loads(json.dumps(DEFAULT_POLICY))
    if path:
        with open(path, encoding="utf-8") as fh:
            user = json.load(fh)
        pol["fail_on"].update(user.get("fail_on") or {})
        pol["ignore"] = user.get("ignore") or []
    return pol


def _ignored(f, ignores, today):
    for ig in ignores:
        ids = {f["id"], *f.get("aliases", [])}
        if ig.get("id") and ig["id"] not in ids:
            continue
        if ig.get("package") and ig["package"] != f.get("component_name"):
            continue
        if ig.get("expires") and date.fromisoformat(ig["expires"]) < today:
            continue  # expired exceptions no longer apply
        return ig
    return None


def evaluate(report: dict, policy: dict) -> dict:
    fo = policy["fail_on"]
    today = date.today()
    violations, ignored = [], []
    for f in report["findings"]:
        r = f.get("reachability") or {}
        if r.get("test_only") and not fo.get("include_test_only"):
            continue
        reasons = []
        if f.get("priority") in (fo.get("priorities") or []):
            reasons.append(f"priority {f['priority']}")
        if f.get("kev") and fo.get("kev") == "any" or (f.get("kev") and fo.get("kev") == "live" and r.get("state") in LIVE):
            reasons.append("CISA KEV")
        if f.get("malicious") and fo.get("malicious"):
            reasons.append("malicious package")
        rs = fo.get("reachable_severity")
        if rs and rs != "off" and r.get("state") == "reachable" and SEV_RANK.get(f["severity"], 0) >= SEV_RANK.get(rs, 9):
            reasons.append(f"reachable {f['severity']}")
        if fo.get("min_risk") is not None and f.get("risk", 0) >= fo["min_risk"]:
            reasons.append(f"risk {f['risk']} >= {fo['min_risk']}")
        if fo.get("epss_live") is not None and f.get("epss") is not None and f["epss"] >= fo["epss_live"] and r.get("state") in LIVE:
            reasons.append(f"EPSS {f['epss']:.2f} on a live path")
        if not reasons:
            continue
        decision = f.get("not_affected") or f.get("accepted")  # recorded in the app, with an expiry
        item = {"id": f["id"], "package": f["component_name"], "version": f.get("component_version"), "priority": f.get("priority"),
                "severity": f["severity"], "reachability": r.get("state"), "reasons": reasons, "fix": f.get("recommended_version")}
        ig = _ignored(f, policy.get("ignore") or [], today) or decision
        (ignored if ig else violations).append({**item, "ignore_reason": ig.get("reason") if ig else None})
    if fo.get("non_oss_licence"):
        for e in report.get("excluded", []):
            if e["reason"].startswith("not open source"):
                violations.append({"id": "LICENCE", "package": e["name"], "version": e["version"], "priority": "-",
                                   "severity": "-", "reachability": "-", "reasons": [e["reason"]], "fix": None})
    if fo.get("typosquat"):
        for c in report.get("components", []):
            for fl in c.get("flags") or []:
                if fl["type"] == "typosquat":
                    violations.append({"id": "TYPOSQUAT", "package": c["name"], "version": c["version"], "priority": "-",
                                       "severity": "-", "reachability": "-", "reasons": [fl["detail"]], "fix": None})
    def other(ident, where, reason):
        violations.append({"id": ident, "package": where, "version": "", "priority": "-", "severity": "-",
                           "reachability": "-", "reasons": [reason], "fix": None})
    level = fo.get("ai_risk")
    if level and level != "off":
        rank = {"low": 1, "medium": 2, "high": 3}
        for r in (report.get("aibom") or {}).get("risks", []):
            if rank.get(r["level"], 0) >= rank.get(level, 9):
                other("AI-RISK", f"{r['file']}:{r['line']}", r["title"])
    if fo.get("secrets"):
        for sec in report.get("secrets") or []:
            if not sec["test_file"]:
                other("SECRET", f"{sec['file']}:{sec['line']}", sec["kind"])
    return {"passed": not violations, "violations": violations, "ignored": ignored}


def template() -> str:
    return json.dumps({**DEFAULT_POLICY, "ignore": [
        {"id": "CVE-0000-00000", "package": "example-package", "reason": "why this is accepted", "expires": "2027-01-31"}]}, indent=2)
