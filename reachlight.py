"""Reachlight command line - for CI pipelines and scripts.

  python reachlight.py scan .                               # scan the current checkout
  python reachlight.py scan https://github.com/org/repo      # clone and scan
  python reachlight.py scan --image nginx:1.25               # scan a container image from its registry
  python reachlight.py scan . --sbom sbom.cdx.json --spdx sbom.spdx.json --sarif reachlight.sarif --policy policy.json
  python reachlight.py recheck report.json --alerts alerts.json   # re-evaluate a stored report against today's data
  python reachlight.py policy-template > reachlight-policy.json
  python reachlight.py serve                                 # start the web UI

Exit codes: 0 = passed, 1 = policy failed, 2 = error.
Secrets are read from environment variables only (never pass a token as an argument):
  --token-env NAME   private repository / registry token   (e.g. GITHUB_TOKEN)
  NVD_API_KEY, DTRACK_URL + DTRACK_API_KEY, ANTHROPIC_API_KEY (or `ant auth login`)
"""
import argparse
import json
import os
import re
import sys

from sbomapp import __version__
from sbomapp.policy import evaluate, load_policy, template


def _write(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data if isinstance(data, str) else json.dumps(data, indent=2))


def cmd_scan(a):
    from sbomapp.exports import to_markdown, to_sarif, to_spdx
    from sbomapp.pipeline import run_scan
    quiet = a.quiet

    def log(m):
        if not quiet:
            print(f"  {m}", file=sys.stderr)

    def stage(name, pct):
        if not quiet:
            print(f"[{pct:3d}%] {name}", file=sys.stderr)

    options = {"include_dev": a.include_dev, "license_lookup": not a.no_licenses, "exclude_unknown_license": a.strict_oss,
               "build_tools": a.build_tools, "network_identify": not a.no_online_identify, "nvd_lookup": not a.no_nvd,
               "ai_agent": a.ai, "ai_max_findings": a.ai_max, "ai_effort": a.ai_effort}
    token = os.environ.get(a.token_env) if a.token_env else None
    target = a.target
    if a.image:
        report, bom = run_scan(None, None, token, options, log, stage, image=a.image)
    elif os.path.isdir(target):
        report, bom = run_scan(a.repo_url, None, None, options, log, stage, source_path=target)
    elif re.match(r"^(https://|[\w.-]+/[\w.-]+$)", target):
        from sbomapp.clone import normalize_repo_url
        report, bom = run_scan(normalize_repo_url(target), a.ref, token, options, log, stage)
    else:
        print(f"error: {target!r} is not a folder, repository URL or owner/repo", file=sys.stderr)
        return 2

    policy = load_policy(a.policy)
    if a.fail_on:
        policy["fail_on"]["priorities"] = [p.strip().upper() for p in a.fail_on.split(",") if p.strip()]
    if a.fail_on_ai:
        policy["fail_on"]["ai_risk"] = a.fail_on_ai
    if a.fail_on_secrets:
        policy["fail_on"]["secrets"] = True
    comment = None
    if a.baseline:  # pull request: judge only what this change introduces
        from sbomapp import gate
        with open(a.baseline, encoding="utf-8") as fh:
            verdict, comment = gate.check(report, json.load(fh), policy)
    else:
        verdict = evaluate(report, policy)
    if a.pr_comment:
        if comment is None:
            print("error: --pr-comment needs --baseline", file=sys.stderr)
            return 2
        _write(a.pr_comment, comment)
    if a.vex:
        from sbomapp import vex
        _write(a.vex, vex.cyclonedx(report))
    if a.openvex:
        from sbomapp import vex
        _write(a.openvex, vex.openvex(report))

    if a.sbom:
        _write(a.sbom, bom)
    if a.spdx:
        _write(a.spdx, to_spdx(report))
    if a.sarif:
        _write(a.sarif, to_sarif(report))
    if a.report:
        _write(a.report, {**report, "policy": verdict})
    md = to_markdown(report, verdict)
    if a.summary:
        _write(a.summary, md)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md)
    if a.dtrack:
        from sbomapp.monitor import push_to_dependency_track
        push_to_dependency_track(bom, report["repo_name"], (report.get("commit") or "")[:12], log)

    s = report["summary"]
    print(f"\nReachlight {__version__} · {report['repo']}")
    ai = s.get("aibom") or {}
    if ai.get("model_files") or ai.get("references") or ai.get("datasets") or ai.get("libraries"):
        print(f"  AI-BOM: {ai['model_files']} model file(s) · {ai['references']} model reference(s) · "
              f"{ai['datasets']} dataset(s) · {ai['libraries']} AI libraries · {ai['risks']} risk(s), {ai['high_risks']} high")
    sec = s.get("secrets") or {}
    if sec.get("total"):
        print(f"  Secrets: {sec['total']} possible credential(s) committed, {sec['high']} high confidence")
    print(f"  {s['components']} OSS components · {s['unique_vulns']} vulnerabilities · "
          f"P1 {s['by_priority']['P1']} · P2 {s['by_priority']['P2']} · reachable {s['by_reachability'].get('reachable', 0)} · "
          f"KEV {s['kev']} · malicious {s.get('malicious', 0)}")
    for v in verdict["violations"][:25]:
        print(f"  ✗ {v['id']:<22} {v['package']} {v.get('version') or ''}  [{', '.join(v['reasons'])}]"
              + (f"  fix: {v['fix']}" if v.get("fix") else ""))
    if len(verdict["violations"]) > 25:
        print(f"  … {len(verdict['violations']) - 25} more")
    for v in verdict["ignored"][:10]:
        print(f"  ~ {v['id']:<22} {v['package']}  ignored: {v.get('ignore_reason')}")
    if a.no_fail:
        print("  policy: report-only mode (--no-fail)")
        return 0
    print("  policy: PASSED" if verdict["passed"] else f"  policy: FAILED ({len(verdict['violations'])} violation(s))")
    return 0 if verdict["passed"] else 1


def cmd_recheck(a):
    from sbomapp.monitor import recheck
    with open(a.report, encoding="utf-8") as fh:
        report = json.load(fh)
    alerts = recheck(report, (lambda m: None) if a.quiet else (lambda m: print(f"  {m}", file=sys.stderr)))
    _write(a.report if not a.out else a.out, report)
    if a.alerts:
        _write(a.alerts, alerts)
    if a.notify and alerts:
        from sbomapp import notify
        for channel, outcome in notify.notify(report.get("repo_name", "project"), alerts).items():
            print(f"  alert to {channel}: {outcome}")
    for al in alerts:
        print(f"  ! {al['type']:<20} {al['id']:<22} {al['package']}  {al['detail']}")
    print(f"{len(alerts)} alert(s)")
    return 1 if alerts and a.fail_on_alert else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="reachlight", description="OSS SBOM, CVE, EPSS and reachability scanner")
    ap.add_argument("--version", action="version", version=f"reachlight {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a folder, repository or container image")
    s.add_argument("target", nargs="?", default=".", help="folder (default .), https repo URL or owner/repo")
    s.add_argument("--image", help="container image reference instead of a repository, e.g. nginx:1.25")
    s.add_argument("--ref", help="branch/tag/commit when cloning")
    s.add_argument("--repo-url", help="canonical repository URL for a local folder (used for first-party detection)")
    s.add_argument("--token-env", help="name of the env var holding a repo/registry token")
    g = s.add_argument_group("scope")
    g.add_argument("--include-dev", action="store_true")
    g.add_argument("--strict-oss", action="store_true", help="drop components with unknown licences")
    g.add_argument("--no-licenses", action="store_true", help="skip deps.dev licence lookups")
    g.add_argument("--no-online-identify", action="store_true", help="don't send file hashes to Maven Central/OSV")
    g.add_argument("--no-nvd", action="store_true")
    g.add_argument("--build-tools", action="store_true", help="resolve trees with go/mvn/gradle/dotnet (runs build config!)")
    g.add_argument("--ai", action="store_true", help="AI reachability agent (Anthropic credentials required)")
    g.add_argument("--ai-max", type=int, default=10)
    g.add_argument("--ai-effort", default="high", choices=["low", "medium", "high", "xhigh"])
    o = s.add_argument_group("outputs")
    o.add_argument("--sbom", help="CycloneDX 1.6 JSON path")
    o.add_argument("--spdx", help="SPDX 2.3 JSON path")
    o.add_argument("--sarif", help="SARIF 2.1.0 path (GitHub code scanning)")
    o.add_argument("--report", help="full JSON report path")
    o.add_argument("--summary", help="Markdown summary path (also appended to $GITHUB_STEP_SUMMARY)")
    o.add_argument("--dtrack", action="store_true", help="upload the SBOM to Dependency-Track (DTRACK_URL, DTRACK_API_KEY)")
    p = s.add_argument_group("policy")
    p.add_argument("--policy", help="policy JSON file (see policy-template)")
    p.add_argument("--fail-on", help="comma-separated priorities that fail the build, e.g. P1,P2")
    p.add_argument("--no-fail", action="store_true", help="report only; always exit 0")
    p.add_argument("--fail-on-ai", choices=["low", "medium", "high"], help="fail on AI-BOM risks at this level or above")
    p.add_argument("--fail-on-secrets", action="store_true", help="fail on committed credentials outside test folders")
    p.add_argument("--baseline", help="JSON report of the base branch: only new problems count")
    p.add_argument("--pr-comment", help="write a pull-request comment (Markdown); needs --baseline")
    o.add_argument("--vex", help="CycloneDX VEX path")
    o.add_argument("--openvex", help="OpenVEX path")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("recheck", help="re-evaluate a stored JSON report against current OSV/EPSS/KEV data")
    r.add_argument("report")
    r.add_argument("--out", help="write the updated report here instead of in place")
    r.add_argument("--alerts", help="write alerts JSON here")
    r.add_argument("--fail-on-alert", action="store_true")
    r.add_argument("--notify", action="store_true", help="send alerts to Slack/Teams/email (see README for settings)")
    r.add_argument("-q", "--quiet", action="store_true")
    r.set_defaults(func=cmd_recheck)

    t = sub.add_parser("policy-template", help="print an example policy file")
    t.set_defaults(func=lambda a: print(template()) or 0)

    v = sub.add_parser("serve", help="start the web UI")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8765)

    def serve(a):
        from sbomapp.server import serve as run
        run(a.host, a.port)
        return 0
    v.set_defaults(func=serve)

    a = ap.parse_args(argv)
    try:
        return a.func(a)
    except KeyboardInterrupt:
        return 2
    except Exception as e:  # report cleanly in CI logs
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
