"""End-to-end scan: clone -> discover -> licence filter -> CVEs -> KEV/EPSS -> reachability -> (AI) -> SBOM."""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone

from . import ai_agent, aibom, secrets
from .clone import clone_repo, remove_tree
from .cyclonedx import build_bom
from .licenses import classify, enrich_licenses
from .parsers import discover
from .reachability import SourceIndex, analyze
from .artifacts import resolve_upstream
from .nvd import nvd_findings
from .vulns import build_findings, combine_probabilities, fetch_records, load_epss, load_kev, query_osv

SEV_DEFAULT = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "none": 0.0, "unknown": 5.0}
SEV_ORDER = ["critical", "high", "medium", "low", "none", "unknown"]
REACH_FACTOR = {"reachable": 1.0, "imported": 0.8, "unknown": 0.7, "transitive": 0.6,
                "not_imported": 0.3, "not_reachable": 0.15}
LIVE_STATES = ("reachable", "imported", "transitive", "unknown")


def risk_score(f) -> tuple[int, str]:
    """0-100 priority blending severity, exploit likelihood (EPSS percentile), KEV and reachability."""
    if f.get("malicious"):
        return 100, "P1"
    cvss = f["cvss_score"] if f.get("cvss_score") is not None else SEV_DEFAULT.get(f["severity"], 5.0)
    pct = f.get("epss_percentile")
    base = 0.45 * cvss / 10 + 0.55 * pct if pct is not None else 0.75 * cvss / 10
    r = f.get("reachability") or {}
    factor = REACH_FACTOR.get(r.get("state"), 0.7) * (0.5 if r.get("test_only") else 1.0)
    risk = 100 * base * factor
    if f.get("kev"):
        risk = max(risk, 90 if r.get("state") in LIVE_STATES and not r.get("test_only") else 55)
    risk = int(round(min(risk, 100)))
    prio = "P1" if risk >= 70 else "P2" if risk >= 45 else "P3" if risk >= 20 else "P4"
    return risk, prio


def local_git_info(path: str) -> dict:
    """Commit/remote of a local checkout (CI), without modifying it."""
    def git(*args):
        try:
            p = subprocess.run(["git", "-C", path, *args], capture_output=True, text=True, timeout=30)
            return p.stdout.strip() if p.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            return ""
    remote = git("remote", "get-url", "origin")
    if remote.startswith("git@"):
        remote = "https://" + remote[4:].replace(":", "/", 1)
    remote = re.sub(r"\.git$", "", re.sub(r"https://[^@/]+@", "https://", remote))  # never keep embedded credentials
    return {"commit": git("rev-parse", "HEAD") or "unknown", "commit_date": git("log", "-1", "--format=%cI"),
            "ref": git("rev-parse", "--abbrev-ref", "HEAD") or "local", "remote": remote}


def run_scan(repo_url: str | None, ref: str | None, token: str | None, options: dict, log, stage,
             source_path: str | None = None, image: str | None = None) -> tuple[dict, dict]:
    """Scan a git URL (cloned), a local folder (scanned in place, read-only) or a container image (pulled)."""
    t0 = time.time()
    cleanup = True
    workdir = tempfile.mkdtemp(prefix="reachlight-")
    image_meta = None
    try:
        if image:
            from .container import pull_and_extract
            stage("clone", 5)
            image_meta = pull_and_extract(image, workdir, log, token=token)
            info = {"commit": image_meta["digest"], "commit_date": image_meta.get("created") or "", "ref": image_meta["tag"]}
            repo_url = image_meta["display"]
        elif source_path:
            remove_tree(workdir)
            workdir, cleanup = os.path.abspath(source_path), False
            stage("clone", 5)
            info = local_git_info(workdir)
            repo_url = repo_url or info.pop("remote", "") or "file://" + workdir.replace("\\", "/")
            info.pop("remote", None)
            log(f"Scanning local folder {workdir} (commit {info['commit'][:12]})")
        else:
            stage("clone", 5)
            log(f"Cloning {repo_url} @ {ref or 'default branch'} (shallow)")
            info = clone_repo(repo_url, ref, token, workdir)
            log(f"Checked out {info['commit'][:12]} ({info['commit_date']})")
        skipped_paths = info.pop("skipped_paths", [])
        for sp in skipped_paths:
            log(f"  warning: skipped file this OS can't check out: {sp}")

        stage("discover", 15)
        network = options.get("network_identify", True) is not False
        ctx = discover(workdir, log, build_tools=bool(options.get("build_tools")) and not image,
                       repo_url=None if image else repo_url, network=network)
        if image_meta:
            from .container import scan_installed
            scan_installed(ctx, workdir, image_meta, log)
            from .parsers import _finalize
            _finalize(ctx)
        comps = ctx.components
        from .supplychain import check_components
        check_components(comps, log)
        log(f"Parsed {len(ctx.manifests)} manifest/lock files; {len(comps)} third-party components")
        ctx.warnings += [f"{sp}: not checked out (invalid path on this OS); not analysed" for sp in skipped_paths]
        for w in ctx.warnings[:20]:
            log(f"  warning: {w}")
        excluded = list(ctx.excluded)

        def drop(key, reason):
            c = comps.pop(key)
            excluded.append({"ecosystem": c.ecosystem, "name": c.name, "version": c.version or "",
                             "reason": reason, "file": sorted(c.files)[0] if c.files else "", "license": c.license})

        if not options.get("include_dev"):
            for k in [k for k, c in comps.items() if c.dev]:
                drop(k, "development-only dependency (enable 'Include dev dependencies' to keep)")

        stage("licenses", 25)
        enrich_licenses(list(comps.values()), options.get("license_lookup", True), log)
        for k, c in list(comps.items()):
            c.license_class = classify(c.license)
            if c.license_class == "non-oss":
                drop(k, f"not open source: licence '{c.license}'")
            elif c.license_class == "unknown" and options.get("exclude_unknown_license"):
                drop(k, "licence unknown (strict OSS mode)")
        for c in comps.values():
            c.deps = {d for d in c.deps if d in comps}
        log(f"OSS components kept: {len(comps)}; excluded: {len(excluded)}")

        stage("vulns", 40)
        resolve_upstream(list(comps.values()), log, network)
        ids_by_comp = query_osv(list(comps.values()), log)
        records = fetch_records({i for ids in ids_by_comp.values() for i in ids}, log)
        findings_by_comp = {k: build_findings(comps[k], ids, records) for k, ids in ids_by_comp.items()}
        findings_by_comp = {k: v for k, v in findings_by_comp.items() if v}
        from .supplychain import mark_malicious
        mark_malicious(comps, findings_by_comp, log)
        from .vulns import fill_severity_from_cves
        fill_severity_from_cves(findings_by_comp, log)
        if options.get("nvd_lookup", True) is not False:
            nvd_findings(list(comps.values()), findings_by_comp, log)
        n_find = sum(len(v) for v in findings_by_comp.values())
        log(f"{n_find} vulnerabilities across {len(findings_by_comp)} components")

        stage("exploit", 55)
        all_cves = {cve for fs in findings_by_comp.values() for f in fs for cve in f["cves"]}
        kev = load_kev(log) if all_cves else {}
        epss = load_epss(all_cves, log) if all_cves else {}
        for fs in findings_by_comp.values():
            for f in fs:
                scored = [(epss[c], c) for c in f["cves"] if epss.get(c, {}).get("epss") is not None]
                if scored:
                    best, _ = max(scored, key=lambda t: t[0]["epss"])
                    f["epss"], f["epss_percentile"], f["epss_date"] = best["epss"], best["percentile"], best["date"]
                k = next((kev[c] for c in f["cves"] if c in kev), None)
                if k:
                    f["kev"] = k

        stage("reachability", 65)
        index = SourceIndex(workdir, exclude=ctx.exclude_paths)
        log("Source files indexed: " + ", ".join(f"{e} {len(v)}" for e, v in index.files.items() if v)
            + (" (truncated)" if index.truncated else ""))
        analyze(index, comps, findings_by_comp)
        from .callgraph import refine_reachability
        refine_reachability(workdir, index, comps, findings_by_comp, log, use_tools=not image)
        for fs in findings_by_comp.values():
            for f in fs:
                f["risk"], f["priority"] = risk_score(f)

        ai_meta = {"enabled": False, "reason": "not requested"}
        if options.get("ai_agent"):
            stage("ai-agent", 75)
            ai_meta = ai_agent.run_agent(workdir, comps, findings_by_comp,
                                         max_findings=int(options.get("ai_max_findings", 10)),
                                         effort=options.get("ai_effort", "high"), log=log)
            for fs in findings_by_comp.values():
                for f in fs:
                    f["risk"], f["priority"] = risk_score(f)

        stage("sbom", 92)
        for k, c in comps.items():
            fs = findings_by_comp.get(k, [])
            c.epss_aggregate = combine_probabilities(f.get("epss") for f in fs) if fs else None
        all_f = [f for fs in findings_by_comp.values() for f in fs]
        uniq_epss = {}
        for f in all_f:
            if f.get("epss") is not None:
                uniq_epss[f["id"]] = max(uniq_epss.get(f["id"], 0), f["epss"])
        live_epss = {}
        for f in all_f:
            if f.get("epss") is not None and (f.get("reachability") or {}).get("state") in LIVE_STATES:
                live_epss[f["id"]] = max(live_epss.get(f["id"], 0), f["epss"])
        repo_name = (image_meta["name"] if image_meta else repo_url.rstrip("/").split("/")[-1])
        meta = {"repo": repo_url, "repo_name": repo_name, **info, "options": _public_opts(options),
                "epss_repo": combine_probabilities(uniq_epss.values()),
                "kind": "image" if image else ("path" if source_path else "git"), "image": image_meta}
        ai_inventory = aibom.scan(workdir, comps, log, lookup=network and options.get("license_lookup", True) is not False)
        bom = aibom.add_to_bom(build_bom(meta, comps, findings_by_comp, excluded), ai_inventory)

        report = _report(meta, comps, findings_by_comp, excluded, ctx, uniq_epss, live_epss, ai_meta, time.time() - t0)
        report["aibom"] = ai_inventory
        report["secrets"] = secrets.scan(workdir, log) if not image else []
        report["summary"]["secrets"] = secrets.counts(report["secrets"])
        report["summary"]["aibom"] = aibom.counts(ai_inventory)
        stage("done", 100)
        log(f"Done in {time.time() - t0:.1f}s")
        return report, bom
    finally:
        if cleanup:
            remove_tree(workdir)


def _public_opts(o):
    return {k: v for k, v in o.items() if k != "token"}


def _report(meta, comps, findings_by_comp, excluded, ctx, uniq_epss, live_epss, ai_meta, duration):
    findings = []
    for k, fs in findings_by_comp.items():
        c = comps[k]
        for f in fs:
            findings.append({**f, "component": k, "component_name": c.name, "component_version": c.version,
                             "ecosystem": c.ecosystem, "purl": c.purl, "direct": c.direct, "dev": c.dev})
    findings.sort(key=lambda f: (-f["risk"], SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 9))
    components = []
    for k, c in sorted(comps.items(), key=lambda kv: (kv[1].ecosystem, kv[1].name.lower())):
        fs = findings_by_comp.get(k, [])
        components.append({
            "key": k, "purl": c.purl, "ecosystem": c.ecosystem, "name": c.name, "version": c.version,
            "version_spec": c.version_spec, "direct": c.direct, "dev": c.dev, "license": c.license,
            "license_class": c.license_class, "files": sorted(c.files),
            "detection": c.extra.get("detection"), "confidence": c.extra.get("confidence"),
            "location": c.extra.get("location"), "hashes": c.extra.get("hashes"), "commit": c.extra.get("commit"),
            "repo": c.extra.get("repo"), "cpe": c.extra.get("cpe"), "embedded_in": c.extra.get("embedded_in"),
            "flags": c.extra.get("flags") or [],
            "os_package": bool(c.extra.get("os_package")), "osv": bool(c.extra.get("osv")),
            "reachability": getattr(c, "reachability", None), "vuln_count": len(fs),
            "max_severity": min((f["severity"] for f in fs), key=lambda s: SEV_ORDER.index(s) if s in SEV_ORDER else 9, default=None),
            "epss_aggregate": c.epss_aggregate, "max_risk": max((f["risk"] for f in fs), default=None),
            "deps": len(c.deps)})
    sev_counts = {s: 0 for s in SEV_ORDER}
    reach_counts = {}
    prio_counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
        st = (f.get("reachability") or {}).get("state", "unknown")
        reach_counts[st] = reach_counts.get(st, 0) + 1
        prio_counts[f["priority"]] += 1
    eco_counts = {}
    for c in comps.values():
        eco_counts[c.ecosystem] = eco_counts.get(c.ecosystem, 0) + 1
    return {
        "repo": meta["repo"], "repo_name": meta["repo_name"], "ref": meta.get("ref"), "commit": meta.get("commit"),
        "kind": meta.get("kind", "git"), "image": meta.get("image"),
        "commit_date": meta.get("commit_date"), "options": meta["options"],
        "scanned_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "duration_s": round(duration, 1),
        "summary": {
            "components": len(comps), "direct": sum(1 for c in comps.values() if c.direct),
            "unpinned": sum(1 for c in comps.values() if not c.version),
            "ecosystems": eco_counts, "vulnerable_components": len(findings_by_comp),
            "findings": len(findings), "unique_vulns": len({f["id"] for f in findings}),
            "by_severity": sev_counts, "by_reachability": reach_counts, "by_priority": prio_counts,
            "kev": len({f["id"] for f in findings if f.get("kev")}),
            "max_epss": max((f["epss"] for f in findings if f.get("epss") is not None), default=None),
            "epss_repo_any": meta["epss_repo"],
            "epss_repo_reachable": combine_probabilities(live_epss.values()),
            "excluded": len(excluded), "manifests": len(ctx.manifests), "ai": ai_meta,
            "malicious": sum(1 for f in findings if f.get("malicious")),
            "suspicious": sum(1 for c in comps.values() if c.extra.get("flags")),
        },
        "findings": findings, "components": components, "excluded": excluded,
        "manifests": ctx.manifests, "warnings": ctx.warnings,
    }
