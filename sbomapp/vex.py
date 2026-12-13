"""VEX export (CycloneDX and OpenVEX).

Only a person's recorded statement says "not affected". What the analysis alone concludes (including
`not_reachable` and AI verdicts) is exported as "under investigation", with the analysis as a note.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from . import __version__

# our key -> (CycloneDX justification, OpenVEX justification)
JUSTIFICATIONS = {
    "code_not_present": ("code_not_present", "vulnerable_code_not_present"),
    "code_not_reachable": ("code_not_reachable", "vulnerable_code_not_in_execute_path"),
    "requires_configuration": ("requires_configuration", "vulnerable_code_cannot_be_controlled_by_adversary"),
    "requires_dependency": ("requires_dependency", "component_not_present"),
    "requires_environment": ("requires_environment", "vulnerable_code_cannot_be_controlled_by_adversary"),
    "protected_by_mitigating_control": ("protected_by_mitigating_control", "inline_mitigations_already_exist"),
}


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _state(f: dict):
    """(status, detail) where status is not_affected | accepted | under_investigation."""
    if f.get("not_affected"):
        n = f["not_affected"]
        return "not_affected", f"{n['reason']} (stated by {n['author']}, valid until {n['expires']})"
    if f.get("accepted"):
        a = f["accepted"]
        return "accepted", f"Risk accepted by {a['author']} until {a['expires']}: {a['reason']}"
    r = f.get("reachability") or {}
    note = f"Automated analysis: {r.get('state', 'unknown')} ({r.get('confidence', 'low')} confidence). {r.get('reason', '')}".strip()
    return "under_investigation", note[:600]


def statements(report: dict, only_statements: bool = False):
    for f in report["findings"]:
        status, detail = _state(f)
        if only_statements and status == "under_investigation":
            continue
        yield f, status, detail


def cyclonedx(report: dict, only_statements: bool = False) -> dict:
    vulns = []
    for f, status, detail in statements(report, only_statements):
        if status == "not_affected":
            analysis = {"state": "not_affected", "justification": JUSTIFICATIONS[f["not_affected"]["justification"]][0], "detail": detail}
        elif status == "accepted":
            analysis = {"state": "exploitable", "response": ["will_not_fix"], "detail": detail}
        else:
            analysis = {"state": "in_triage", "detail": detail}
        vulns.append({"id": f["id"], "analysis": analysis, "affects": [{"ref": f["purl"]}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": _now(), "tools": {"components": [{"type": "application", "name": "reachlight", "version": __version__}]},
                         "component": {"type": "application", "name": report.get("repo_name") or "project", "bom-ref": "project"}},
            "vulnerabilities": vulns}


def openvex(report: dict, only_statements: bool = False) -> dict:
    out = []
    for f, status, detail in statements(report, only_statements):
        item = {"vulnerability": {"name": f["id"], "aliases": [a for a in f.get("aliases", []) if a != f["id"]]},
                "products": [{"@id": f["purl"]}]}
        if status == "not_affected":
            item.update(status="not_affected", justification=JUSTIFICATIONS[f["not_affected"]["justification"]][1],
                        impact_statement=detail)
        elif status == "accepted":
            item.update(status="affected", action_statement=detail)
        else:
            item.update(status="under_investigation", status_notes=detail)
        out.append(item)
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"urn:uuid:{uuid.uuid4()}", "author": "Reachlight",
            "timestamp": _now(), "version": 1, "tooling": f"reachlight {__version__}", "statements": out}
