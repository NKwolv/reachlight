"""Manual severity overrides, with a required name, reason and expiry, and an append-only audit log.

An override is tied to repository + package (ecosystem and name) + advisory, so it survives re-scans and
version bumps until it expires. It is applied when a report or SBOM is served; the stored scan stays as
scanned. The original severity is always kept and shown.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import date, datetime, timedelta, timezone

from .util import DATA_DIR
from .vex import JUSTIFICATIONS

PATH = DATA_DIR / "overrides.json"
SEVERITIES = ("critical", "high", "medium", "low")
MAX_DAYS = 365
_lock = threading.Lock()


class OverrideError(ValueError):
    pass


def _load() -> dict:
    try:
        d = json.loads(PATH.read_text("utf-8"))
    except FileNotFoundError:
        d = {}
    # A damaged file must not be silently replaced by an empty one: let the error surface.
    d.setdefault("active", {})
    d.setdefault("audit", [])
    return d


def _save(d: dict) -> None:
    PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(d, indent=2), "utf-8")
    os.replace(tmp, PATH)


def _key(repo: str, component_key: str, advisory: str) -> str:
    eco, name = component_key.split("|")[:2]
    return "\x1f".join((repo, eco, name, advisory))


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def set_override(report: dict, component_key: str, advisory: str, severity: str, reason: str, author: str, expires: str) -> None:
    f = next((f for f in report["findings"] if f["component"] == component_key and f["id"] == advisory), None)
    if not f:
        raise OverrideError("finding not found in this check")
    if f.get("malicious"):
        raise OverrideError("a malicious package cannot be downgraded; remove it")
    if severity not in SEVERITIES:
        raise OverrideError("severity must be critical, high, medium or low")
    reason, author = (reason or "").strip(), (author or "").strip()
    if not 10 <= len(reason) <= 1000:
        raise OverrideError("give a reason of 10 to 1000 characters")
    if not 2 <= len(author) <= 80:
        raise OverrideError("enter your name (2 to 80 characters)")
    try:
        until = date.fromisoformat(expires or "")
    except ValueError:
        raise OverrideError("choose an expiry date")
    if not date.today() < until <= date.today() + timedelta(days=MAX_DAYS):
        raise OverrideError(f"expiry must be in the future and within {MAX_DAYS} days")
    entry = {"severity": severity, "reason": reason, "author": author, "expires": until.isoformat(), "created": _now(),
             "published": f["severity"]}
    with _lock:
        d = _load()
        d["active"][_key(report["repo"], component_key, advisory)] = entry
        d["audit"].append({"action": "set", "repo": report["repo"], "component": component_key, "advisory": advisory,
                           "original_severity": f["severity"], **entry})
        _save(d)


def remove_override(report: dict, component_key: str, advisory: str, author: str) -> None:
    author = (author or "").strip()
    if not 2 <= len(author) <= 80:
        raise OverrideError("enter your name (2 to 80 characters)")
    with _lock:
        d = _load()
        if not d["active"].pop(_key(report["repo"], component_key, advisory), None):
            raise OverrideError("no override on this finding")
        d["audit"].append({"action": "removed", "repo": report["repo"], "component": component_key,
                           "advisory": advisory, "author": author, "created": _now()})
        _save(d)


def _check_note(reason: str, author: str, expires: str) -> dict:
    reason, author = (reason or "").strip(), (author or "").strip()
    if not 10 <= len(reason) <= 1000:
        raise OverrideError("give a reason of 10 to 1000 characters")
    if not 2 <= len(author) <= 80:
        raise OverrideError("enter your name (2 to 80 characters)")
    try:
        until = date.fromisoformat(expires or "")
    except ValueError:
        raise OverrideError("choose an expiry date")
    if not date.today() < until <= date.today() + timedelta(days=MAX_DAYS):
        raise OverrideError(f"expiry must be in the future and within {MAX_DAYS} days")
    return {"reason": reason, "author": author, "expires": until.isoformat(), "created": _now()}


def bulk(report: dict, action: str, items: list, severity: str = "", reason: str = "", author: str = "",
         expires: str = "", justification: str = "") -> int:
    """Apply one change to several findings. Everything is validated before anything is written."""
    if action not in ("severity", "accept", "unaccept", "not_affected"):
        raise OverrideError("unknown action")
    if not isinstance(items, list) or not 1 <= len(items) <= 200:
        raise OverrideError("select 1 to 200 findings")
    by = {(f["component"], f["id"]): f for f in report["findings"]}
    chosen = []
    for item in items:
        f = by.get((str((item or {}).get("component")), str((item or {}).get("advisory"))))
        if not f:
            raise OverrideError("a selected finding is not in this check")
        if f.get("malicious") and action != "unaccept":
            raise OverrideError("malicious packages cannot be accepted or downgraded; deselect them")
        chosen.append(f)
    if action == "not_affected" and justification not in JUSTIFICATIONS:
        raise OverrideError("choose why it is not affected")
    if action == "severity" and severity not in SEVERITIES:
        raise OverrideError("severity must be critical, high, medium or low")
    author = (author or "").strip()
    if action == "unaccept":
        if not 2 <= len(author) <= 80:
            raise OverrideError("enter your name (2 to 80 characters)")
        note = {"author": author, "created": _now()}
    else:
        note = _check_note(reason, author, expires)
    with _lock:
        d = _load()
        accepted = d.setdefault("accepted", {})
        unaffected = d.setdefault("not_affected", {})
        for f in chosen:
            key = _key(report["repo"], f["component"], f["id"])
            if action == "severity":
                d["active"][key] = {**note, "severity": severity, "published": f.get("original_severity") or f["severity"]}
            elif action == "accept":
                accepted[key] = dict(note)
                unaffected.pop(key, None)  # one decision per finding
            elif action == "not_affected":
                unaffected[key] = {**note, "justification": justification}
                accepted.pop(key, None)
            else:
                was = (accepted.pop(key, None), unaffected.pop(key, None))
                if not any(was):
                    continue
            d["audit"].append({"action": {"severity": "set", "accept": "accepted", "unaccept": "decision removed",
                                          "not_affected": "marked not affected"}[action],
                               "repo": report["repo"], "component": f["component"], "advisory": f["id"],
                               **({"severity": severity} if action == "severity" else {}),
                               **({"justification": justification} if action == "not_affected" else {}), **note})
        _save(d)
    return len(chosen)


def apply(report: dict) -> dict:
    """Apply unexpired overrides to a freshly loaded report, re-scoring and re-counting."""
    from .monitor import _refresh_summary
    from .pipeline import risk_score
    with _lock:
        data = _load()
    active, accepted, unaffected = data["active"], data.get("accepted", {}), data.get("not_affected", {})
    today, changed = date.today().isoformat(), False
    for f in report["findings"]:
        a = accepted.get(_key(report["repo"], f["component"], f["id"]))
        if a and a["expires"] > today and not f.get("malicious"):
            f["accepted"] = a  # recorded decision: priority and counts stay as they are
        n = unaffected.get(_key(report["repo"], f["component"], f["id"]))
        if n and n["expires"] > today and not f.get("malicious"):
            f["not_affected"] = n
        o = active.get(_key(report["repo"], f["component"], f["id"]))
        if not o or f.get("malicious"):
            continue
        if o["expires"] <= today:
            f["override_expired"] = o
            continue
        f["original_severity"], f["original_risk"], f["original_priority"] = f["severity"], f["risk"], f["priority"]
        f["override"] = o
        if o.get("published") and o["published"] != f["severity"]:
            f["override_stale"] = True  # the publisher changed the rating after this override was made
        f["severity"] = o["severity"]
        # score from the chosen severity instead of the published CVSS
        f["risk"], f["priority"] = risk_score({**f, "cvss_score": None})
        changed = True
    if changed:
        report["findings"].sort(key=lambda f: -f.get("risk", 0))
        _refresh_summary(report)
        for c in report["components"]:
            fs = [f for f in report["findings"] if f["component"] == c["key"]]
            if fs:
                order = ["critical", "high", "medium", "low", "none", "unknown"]
                c["max_severity"] = min((f["severity"] for f in fs), key=order.index)
                c["max_risk"] = max(f["risk"] for f in fs)
    return report


def apply_to_bom(bom: dict, report: dict) -> dict:
    """Record applied overrides in the CycloneDX document. `report` must already have been through apply()."""
    stated = {(f["purl"], f["id"]): f["not_affected"] for f in report["findings"] if f.get("not_affected")}
    for v in bom.get("vulnerabilities", []):
        n = next((stated[(x["ref"], v["id"])] for x in v.get("affects", []) if (x["ref"], v["id"]) in stated), None)
        if n:
            v["analysis"] = {"state": "not_affected", "justification": n["justification"],
                             "detail": f"{n['reason']} (stated by {n['author']}, valid until {n['expires']})"}
    accepted = {(f["purl"], f["id"]): f["accepted"] for f in report["findings"] if f.get("accepted")}
    for v in bom.get("vulnerabilities", []):
        a = next((accepted[(x["ref"], v["id"])] for x in v.get("affects", []) if (x["ref"], v["id"]) in accepted), None)
        if a:
            analysis = v.setdefault("analysis", {"state": "in_triage"})
            analysis["response"] = sorted({*analysis.get("response", []), "will_not_fix"})
            note = f"Risk accepted by {a['author']} until {a['expires']}: {a['reason']}"
            analysis["detail"] = f"{analysis.get('detail', '')} | {note}".strip(" |")
    by = {(f["purl"], f["id"]): f for f in report["findings"] if f.get("override")}
    for v in bom.get("vulnerabilities", []):
        f = next((by[(a["ref"], v["id"])] for a in v.get("affects", []) if (a["ref"], v["id"]) in by), None)
        if not f:
            continue
        o = f["override"]
        v["ratings"] = [{"source": {"name": "Manual override"}, "severity": o["severity"], "method": "other"},
                        *v.get("ratings", [])]
        note = (f"Severity set to {o['severity']} (was {f['original_severity']}) by {o['author']} until "
                f"{o['expires']}: {o['reason']}")
        analysis = v.setdefault("analysis", {"state": "in_triage"})
        analysis["detail"] = f"{analysis.get('detail', '')} | {note}".strip(" |")
        props = [p for p in v.get("properties", []) if p["name"] not in ("reachlight:risk:score", "reachlight:risk:priority")]
        for name, value in (("risk:score", f["risk"]), ("risk:priority", f["priority"]),
                            ("override:severity", o["severity"]), ("override:original-severity", f["original_severity"]),
                            ("override:author", o["author"]), ("override:reason", o["reason"]),
                            ("override:expires", o["expires"])):
            props.append({"name": f"reachlight:{name}", "value": str(value)})
        v["properties"] = props
    return bom
