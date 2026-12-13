"""What changed since the previous check of the same project: new, still open and no longer found.

A finding is matched on package (ecosystem and name) plus advisory ID or alias, not on version, so upgrading
to a release that is still affected counts as "still open". "Fixed" means "no longer reported": the package
may have been upgraded or removed, or the advisory withdrawn.
"""
from __future__ import annotations

# Options that change which components or advisories a check can see.
SCOPE_OPTIONS = ("include_dev", "exclude_unknown_license", "build_tools", "network_identify", "nvd_lookup")


def _keys(f: dict) -> set[tuple]:
    base = (f.get("ecosystem"), f.get("component_name"))
    return {(*base, i) for i in (f.get("id"), *(f.get("aliases") or [])) if i}


def compare(report: dict, previous: dict | None, previous_job: dict | None = None) -> dict | None:
    """Mark each finding in `report` with change = new|open and return the totals. None without a previous check."""
    if previous is None:
        return None
    before = set().union(*(_keys(f) for f in previous["findings"]))
    now = set().union(*(_keys(f) for f in report["findings"]))
    new = 0
    for f in report["findings"]:
        f["change"] = "open" if _keys(f) & before else "new"
        new += f["change"] == "new"
    fixed, seen = [], set()
    for f in previous["findings"]:
        keys = _keys(f)
        if keys & now or keys & seen:
            continue
        seen |= keys
        fixed.append({k: f.get(k) for k in ("id", "component_name", "component_version", "ecosystem", "severity", "priority", "summary")})
    fixed.sort(key=lambda f: (f.get("priority") or "P9", f.get("component_name") or ""))
    old_opts, opts = previous.get("options") or {}, report.get("options") or {}
    return {
        "since": previous.get("scanned_at"), "previous_id": (previous_job or {}).get("id"),
        "new": new, "open": len(report["findings"]) - new, "fixed": fixed,
        "settings_differ": any(old_opts.get(k) != opts.get(k) for k in SCOPE_OPTIONS),
    }


def previous_job(jobs, job: dict) -> dict | None:
    """The latest finished check of the same project and branch that started before `job`."""
    same = [j for j in jobs if j.get("status") == "done" and j["id"] != job["id"] and j.get("repo") == job.get("repo")
            and (j.get("ref") or "") == (job.get("ref") or "") and j.get("created", 0) < job.get("created", 0)]
    return max(same, key=lambda j: j["created"], default=None)
