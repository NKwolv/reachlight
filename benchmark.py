"""Accuracy benchmark: Reachlight vs OSV-Scanner, Trivy and Grype on the same source folders.

  python benchmark.py path/to/repo1 path/to/repo2 ... [--out benchmark.md] [--json benchmark.json]

For each folder it runs every scanner that is installed (osv-scanner, trivy, grype), normalises their output to
  packages:        (ecosystem, name, version)
  vulnerabilities: (package name, vuln id) where ids are compared through their aliases (CVE/GHSA/OSV)
and reports, per tool pair, what both found and what only one found. Use it to spot parser gaps (packages Reachlight
misses) and over-reporting (vulns only Reachlight reports), then read the "only in" lists to judge who is right.
No tool is treated as ground truth.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys

from sbomapp.pipeline import run_scan
from sbomapp.util import pep503

ECO_ALIASES = {"pypi": "PyPI", "python": "PyPI", "python-pkg": "PyPI", "npm": "npm", "node-pkg": "npm", "go": "Go",
               "gomod": "Go", "go-module": "Go", "golang": "Go", "crates.io": "crates.io", "cargo": "crates.io",
               "rust-crate": "crates.io", "rubygems": "RubyGems", "gem": "RubyGems", "gemspec": "RubyGems",
               "bundler": "RubyGems", "packagist": "Packagist", "composer": "Packagist", "php-composer": "Packagist",
               "maven": "Maven", "java-archive": "Maven", "pom": "Maven", "gradle": "Maven", "jar": "Maven",
               "nuget": "NuGet", "dotnet": "NuGet", "dotnet-core": "NuGet", "pub": "Pub", "swifturl": "SwiftURL",
               "swift": "SwiftURL", "hex": "Hex", "conan": "ConanCenter", "pipenv": "PyPI", "poetry": "PyPI",
               "pip": "PyPI", "yarn": "npm", "pnpm": "npm", "javascript": "npm"}


def norm_pkg(eco, name, version):
    e = ECO_ALIASES.get((eco or "").lower(), eco or "?")
    n = pep503(name) if e == "PyPI" else (name.lower() if e in ("NuGet", "Packagist") else name)
    return (e, n, (version or "").lstrip("v") if e == "Go" else (version or ""))


IMAGES = {"osv-scanner": "ghcr.io/google/osv-scanner:v2.7.1", "trivy": "aquasec/trivy:0.77.0", "grype": "anchore/grype:v0.104.0"}
USE_DOCKER = False


def docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def tool_cmd(tool: str, path: str, args_fn):
    """Native binary if on PATH, else the pinned container image with the folder mounted read-only at /src."""
    exe = shutil.which(tool)
    if exe and not USE_DOCKER:
        return [exe, *args_fn(path)]
    if USE_DOCKER:
        mount = ["-v", f"{os.path.abspath(path)}:/src:ro"]
        cache = ["-v", "reachlight-bench-trivy:/root/.cache/trivy"] if tool == "trivy" else \
            (["-v", "reachlight-bench-grype:/root/.cache/grype"] if tool == "grype" else [])
        return ["docker", "run", "--rm", "--network", "bridge", *mount, *cache, IMAGES[tool], *args_fn("/src")]
    return None


def available(tool: str) -> bool:
    return bool(shutil.which(tool)) or USE_DOCKER


def run(cmd, cwd=None):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
    return p.stdout


def reachlight(path):
    rep, _ = run_scan(None, None, None, {"include_dev": True, "nvd_lookup": False}, lambda m: None, lambda s, p: None, source_path=path)
    pkgs = {norm_pkg(c["ecosystem"], c["name"], c.get("version")) for c in rep["components"] if c.get("version")}
    vulns = {(norm_pkg(f["ecosystem"], f["component_name"], f.get("component_version"))[1], frozenset([f["id"], *f["aliases"]])) for f in rep["findings"]}
    return pkgs, vulns


def osv_scanner(path):
    cmd = tool_cmd("osv-scanner", path, lambda p: ["scan", "source", "-r", "--format", "json", p])
    if not cmd:
        return None
    out = run(cmd)
    d = json.loads(out or "{}")
    pkgs, vulns = set(), set()
    for res in d.get("results", []):
        for p in res.get("packages", []):
            pk = p["package"]
            key = norm_pkg(pk.get("ecosystem"), pk.get("name"), pk.get("version"))
            pkgs.add(key)
            for v in p.get("vulnerabilities", []):
                vulns.add((key[1], frozenset([v["id"], *(v.get("aliases") or [])])))
    return pkgs, vulns


def trivy(path):
    cmd = tool_cmd("trivy", path, lambda p: ["fs", "--quiet", "--format", "json", "--scanners", "vuln", "--list-all-pkgs",
                                             "--include-dev-deps", p])
    if not cmd:
        return None
    d = json.loads(run(cmd) or "{}")
    pkgs, vulns = set(), set()
    for res in d.get("Results", []):
        eco = res.get("Type")
        for p in res.get("Packages") or []:
            pkgs.add(norm_pkg(eco, p.get("Name"), p.get("Version")))
        for v in res.get("Vulnerabilities") or []:
            key = norm_pkg(eco, v.get("PkgName"), v.get("InstalledVersion"))
            vulns.add((key[1], frozenset([v["VulnerabilityID"], *[r for r in (v.get("VendorIDs") or [])]])))
    return pkgs, vulns


def grype(path):
    cmd = tool_cmd("grype", path, lambda p: [f"dir:{p}", "-o", "json", "-q"])
    if not cmd:
        return None
    d = json.loads(run(cmd) or "{}")
    pkgs, vulns = set(), set()
    for m in d.get("matches", []):
        a = m["artifact"]
        key = norm_pkg(a.get("type"), a.get("name"), a.get("version"))
        pkgs.add(key)
        v = m["vulnerability"]
        vulns.add((key[1], frozenset([v["id"], *[r["id"] for r in m.get("relatedVulnerabilities") or []]])))
    return pkgs, vulns


def vuln_overlap(a, b):
    """Match findings by package name + any shared alias."""
    matched_a, matched_b = set(), set()
    for x in a:
        for y in b:
            if x[0] == y[0] and x[1] & y[1]:
                matched_a.add(x)
                matched_b.add(y)
    return matched_a, a - matched_a, b - matched_b


def label(v):
    ids = sorted(v[1], key=lambda i: (not i.startswith("CVE-"), i))
    return f"{v[0]}:{ids[0]}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--out", default="benchmark.md")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--docker", action="store_true", help="run comparison tools as pinned containers (needs Docker)")
    ap.add_argument("--tools", default="osv-scanner,trivy", help="comma-separated: osv-scanner,trivy,grype")
    a = ap.parse_args()
    global USE_DOCKER
    USE_DOCKER = a.docker or (not any(shutil.which(t) for t in ("osv-scanner", "trivy", "grype")) and docker_ok())
    tools = {"osv-scanner": osv_scanner, "trivy": trivy, "grype": grype}
    wanted = [t.strip() for t in a.tools.split(",") if t.strip() in tools]
    avail = [t for t in wanted if available(t)]
    if not avail:
        print("No comparison scanner found on PATH. Install at least one of: osv-scanner, trivy, grype "
              "(see the README Benchmark section), then re-run.", file=sys.stderr)
        return 2
    how = "pinned containers: " + ", ".join(IMAGES[t] for t in avail) if USE_DOCKER else "native binaries"
    md, data = ["# Reachlight benchmark", "", f"Compared with: {', '.join(avail)} ({how})", ""], {}
    for path in a.paths:
        name = os.path.basename(os.path.abspath(path))
        print(f"== {name}", file=sys.stderr)
        results = {"reachlight": reachlight(path)}
        for t in avail:
            try:
                results[t] = tools[t](path)
            except Exception as e:  # keep benchmarking other tools
                print(f"  {t} failed: {e}", file=sys.stderr)
        md += [f"## {name}", "", "| Tool | Packages | Vulnerabilities |", "|---|---|---|"]
        md += [f"| {t} | {len(r[0])} | {len(r[1])} |" for t, r in results.items() if r]
        md.append("")
        data[name] = {}
        for t in avail:
            if not results.get(t):
                continue
            rp, rv = results["reachlight"]
            tp, tv = results[t]
            both_v, only_r, only_t = vuln_overlap(rv, tv)
            pk_only_r, pk_only_t = rp - tp, tp - rp
            md += [f"### Reachlight vs {t}", "",
                   f"- Packages: both {len(rp & tp)}, only Reachlight {len(pk_only_r)}, only {t} {len(pk_only_t)}",
                   f"- Vulnerabilities: both {len(both_v)}, only Reachlight {len(only_r)}, only {t} {len(only_t)}", ""]
            if pk_only_t:
                md += [f"<details><summary>Packages only {t} found ({len(pk_only_t)})</summary>", "",
                       ", ".join(sorted(f"{e}:{n}@{v}" for e, n, v in pk_only_t)[:200]), "", "</details>", ""]
            if only_t:
                md += [f"<details><summary>Vulnerabilities only {t} reported ({len(only_t)})</summary>", "",
                       ", ".join(sorted(label(v) for v in only_t)[:200]), "", "</details>", ""]
            if only_r:
                md += ["<details><summary>Vulnerabilities only Reachlight reported " f"({len(only_r)})</summary>", "",
                       ", ".join(sorted(label(v) for v in only_r)[:200]), "", "</details>", ""]
            data[name][t] = {"packages": {"both": len(rp & tp), "only_reachlight": len(pk_only_r), "only_other": len(pk_only_t)},
                             "vulns": {"both": len(both_v), "only_reachlight": len(only_r), "only_other": len(only_t)}}
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(md))
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
    print(f"wrote {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
