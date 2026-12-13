"""All projects at a glance, fix targets ("overdue"), and how a package is pulled in."""
from __future__ import annotations

import json
from collections import deque
from datetime import date, datetime

from . import overrides

# Days from when Reachlight first saw a finding until it counts as overdue. "Low" has no target.
TARGET_DAYS = {"P1": 7, "P2": 30, "P3": 90}
_cache: dict[str, tuple] = {}


def _report(scans_dir, job):
    path = scans_dir / job["id"] / "report.json"
    try:
        stamp = path.stat().st_mtime_ns
        if job["id"] not in _cache or _cache[job["id"]][0] != stamp:
            _cache[job["id"]] = (stamp, json.loads(path.read_text("utf-8")))
        return _cache[job["id"]][1]
    except (OSError, ValueError):
        return None


def _keys(f):
    return {(f.get("ecosystem"), f.get("component_name"), i) for i in (f.get("id"), *(f.get("aliases") or [])) if i}


def _first_seen(scans_dir, history):
    """Key -> date of the earliest stored check of this project and branch that reported it."""
    seen: dict = {}
    for job in sorted(history, key=lambda j: j["created"]):
        report = _report(scans_dir, job)
        for f in (report or {}).get("findings", []):
            for k in _keys(f):
                seen.setdefault(k, date.fromtimestamp(job["created"]))
    return seen


def portfolio(scans_dir, jobs: list, today: date | None = None) -> list:
    today = today or date.today()
    projects: dict = {}
    for j in jobs:
        if j.get("status") == "done":
            # GitHub treats owner and repository names as case-insensitive
            kind = j.get("kind") or "git"
            projects.setdefault((kind, (j.get("repo") or "").lower() if kind == "git" else j.get("repo")), []).append(j)
    out = []
    for (kind, _), history in projects.items():
        history.sort(key=lambda j: -j["created"])
        latest = history[0]
        repo = latest.get("repo")
        stored = _report(scans_dir, latest)
        if stored is None:
            continue
        report = overrides.apply(json.loads(json.dumps(stored)))
        same_branch = [j for j in history if (j.get("ref") or "") == (latest.get("ref") or "")]
        first = _first_seen(scans_dir, same_branch)
        overdue, oldest = 0, 0
        for f in report["findings"]:
            limit = TARGET_DAYS.get(f.get("priority"))
            if limit is None or f.get("accepted") or f.get("not_affected"):
                continue
            since = min((first[k] for k in _keys(f) if k in first), default=today)
            late = (today - since).days - limit
            if late > 0:
                overdue += 1
                oldest = max(oldest, late)
        s = report["summary"]
        out.append({
            "id": latest["id"], "repo": repo, "kind": kind, "ref": latest.get("ref"),
            "checked": latest.get("finished") or latest["created"],
            "p1": s["by_priority"]["P1"], "p2": s["by_priority"]["P2"], "vulns": s["unique_vulns"],
            "kev": s.get("kev", 0), "malicious": s.get("malicious", 0),
            "accepted": sum(1 for f in report["findings"] if f.get("accepted")),
            "overdue": overdue, "days_late": oldest,
            "max_risk": max((f.get("risk", 0) for f in report["findings"] if not (f.get("accepted") or f.get("not_affected"))), default=0),
            "trend": [j["summary"]["unique_vulns"] for j in same_branch[:8] if j.get("summary")][::-1],
        })
    out.sort(key=lambda p: (-p["malicious"], -p["p1"], -p["overdue"], -p["max_risk"], -p["p2"], -p["vulns"], p["repo"] or ""))
    return out


def dependency_paths(bom: dict, purl: str, limit: int = 3) -> dict:
    """Shortest chains from the project to a package, from the SBOM's dependency graph."""
    names = {c["bom-ref"]: (f"{c['group']}:{c['name']}" if c.get("group") else c["name"]) + (f" {c['version']}" if c.get("version") else "")
             for c in bom.get("components", []) if c.get("bom-ref")}
    root = ((bom.get("metadata") or {}).get("component") or {}).get("bom-ref")
    graph = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}
    if purl not in names:
        return {"paths": [], "known": False}
    # packages nothing points to hang directly off the project
    queue, paths, visits = deque([[ref] for ref in graph.get(root, [])]), [], {}
    while queue and len(paths) < limit:
        chain = queue.popleft()
        node = chain[-1]
        if node == purl:
            paths.append([names.get(r, r) for r in chain])
            continue
        visits[node] = visits.get(node, 0) + 1
        if visits[node] > limit or len(chain) > 12:
            continue
        queue.extend(chain + [child] for child in graph.get(node, []) if child not in chain)
    # a chain through another listed path's prefix is noise; keep distinct ones only
    unique = []
    for p in paths:
        if p not in unique:
            unique.append(p)
    linked = any(len(p) > 1 for p in unique) or any(graph.get(r) for r in graph.get(root, []))
    return {"paths": unique, "known": True, "tree": bool(linked)}
