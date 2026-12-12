"""Opt-in: resolve the exact dependency tree with the project's own build tools.

Manifests alone can't give a full, version-accurate tree for Maven, Gradle, .NET or Go. When the
"Use build tools" option is on and a tool is installed, this asks it for the resolved graph:

  Go      go list -m -json all  +  go mod graph   (module metadata only; no repo code runs)
  Maven   mvn dependency:tree                     (runs the POM's build extensions/plugins)
  Gradle  gradle <init-script task>               (EXECUTES build.gradle(.kts) code)
  .NET    dotnet restore -> obj/project.assets.json (runs MSBuild targets/imports from the repo)

Maven, Gradle and .NET evaluate build configuration from the repository, which can execute code
from it: only enable this for repositories you trust. Repo wrapper scripts (mvnw, gradlew) are
never used; only tools already installed on PATH are.
Results for a project replace the manifest-derived entries of the same ecosystem in that folder.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import tempfile

TIMEOUT = 900

GRADLE_INIT = """
allprojects {
    tasks.register("ossSbomDeps", org.gradle.api.tasks.diagnostics.DependencyReportTask) {
        def wanted = ["runtimeClasspath", "testRuntimeClasspath", "releaseRuntimeClasspath"]
        setConfigurations(project.configurations.matching { wanted.contains(it.name) }.toSet())
    }
}
"""


class Resolved:
    """A resolved graph: nodes keyed by (name, version) plus parent->child edges."""

    def __init__(self):
        self.nodes: dict[tuple, dict] = {}
        self.edges: set[tuple] = set()
        self.first_party: set[str] = set()

    def node(self, name, version, dev=False, direct=False):
        k = (name, version)
        n = self.nodes.setdefault(k, {"dev": dev, "direct": direct})
        n["dev"] = n["dev"] and dev  # prod anywhere wins
        n["direct"] = n["direct"] or direct
        return k


# ----------------------------------------------------------------------------- output parsers
def parse_go(list_json: str, graph: str) -> Resolved:
    r = Resolved()
    dec, i, mods = json.JSONDecoder(), 0, []
    text = list_json.strip()
    while i < len(text):
        obj, j = dec.raw_decode(text, i)
        mods.append(obj)
        i = j
        while i < len(text) and text[i].isspace():
            i += 1
    selected, orig_ver = {}, {}
    for m in mods:
        path, ver, rep = m.get("Path"), m.get("Version"), m.get("Replace") or {}
        if m.get("Main"):
            r.first_party.add(path)
            continue
        if rep and not rep.get("Version"):  # replaced by a local directory
            r.first_party.add(path)
            continue
        name, version = (rep["Path"], rep["Version"]) if rep else (path, ver)
        if not version:
            continue
        selected[path] = (name, version)
        orig_ver[path] = ver
        r.node(name, version, direct=not m.get("Indirect"))
    for line in graph.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        (pp, _, pv), (cp, _, cv) = (p.partition("@") for p in parts)
        child = selected.get(cp)
        if not child:
            continue
        if pp in r.first_party or not pv:
            continue
        parent = selected.get(pp)
        if parent and orig_ver.get(pp) == pv:  # only edges from the version actually selected
            r.edges.add((parent, child))
    return r


_TREE_LINE = re.compile(r"^([| ]*)[+\\]-+ (.+)$")


def parse_maven_tree(text: str) -> Resolved:
    """`mvn dependency:tree` text output (one or more module trees)."""
    r = Resolved()
    stack: list = []
    for raw in text.splitlines():
        line = re.sub(r"^\[INFO\]\s?", "", raw.rstrip())
        if not line.strip():
            continue
        m = _TREE_LINE.match(line)
        if not m:
            coords = line.strip().split(":")
            if len(coords) >= 4 and " " not in line.strip():
                r.first_party.add(f"{coords[0]}:{coords[1]}")
                stack = []
            continue
        depth = len(m.group(1)) // 3
        item = re.sub(r"\s*\(.*\)\s*$", "", m.group(2)).strip()
        parts = item.split(":")
        if len(parts) == 5:
            g, a, _t, v, scope = parts
        elif len(parts) == 6:
            g, a, _t, _c, v, scope = parts
        else:
            continue
        name = f"{g}:{a}"
        if name in r.first_party:
            stack = stack[:depth] + [None]
            continue
        parent = next((s for s in reversed(stack[:depth]) if s), None) if depth else None
        k = r.node(name, v, dev=scope == "test", direct=depth == 0 or all(s is None for s in stack[:depth]))
        if parent:
            r.edges.add((parent, k))
        stack = stack[:depth] + [k]
    return r


def parse_gradle_tree(text: str) -> Resolved:
    """Output of Gradle's dependency report (dependencies / DependencyReportTask)."""
    r = Resolved()
    stack: list = []
    dev = False
    for raw in text.splitlines():
        line = raw.rstrip()
        cfg = re.match(r"^(\w+) - ", line)
        if cfg:
            dev = "test" in cfg.group(1).lower()
            stack = []
            continue
        m = _TREE_LINE.match(line)
        if not m:
            continue
        depth = len(m.group(1)) // 5
        item = m.group(2).strip()
        if re.search(r"\((c|n)\)$", item) or item.endswith("FAILED"):
            stack = stack[:depth] + [None]
            continue
        item = re.sub(r"\s*\((\*|c|n)\)$", "", item).strip()
        if item.startswith("project "):
            r.first_party.add(item.split()[-1])
            stack = stack[:depth] + [None]
            continue
        mm = re.match(r"^([^:\s]+):([^:\s]+)(?::([^\s]+))?(?:\s*->\s*([^\s]+))?", item)
        if not mm:
            continue
        g, a, req, sel = mm.groups()
        v = sel or req
        if not v or "{" in v:
            stack = stack[:depth] + [None]
            continue
        parent = next((s for s in reversed(stack[:depth]) if s), None) if depth else None
        k = r.node(f"{g}:{a}", v, dev=dev, direct=all(s is None for s in stack[:depth]))
        if parent:
            r.edges.add((parent, k))
        stack = stack[:depth] + [k]
    return r


def parse_assets_json(data: dict) -> Resolved:
    """.NET obj/project.assets.json written by `dotnet restore`."""
    r = Resolved()
    proj = data.get("project") or {}
    name = (proj.get("restore") or {}).get("projectName")
    if name:
        r.first_party.add(name)
    direct, build_only = set(), set()
    for fw in (proj.get("frameworks") or {}).values():
        for dep, info in (fw.get("dependencies") or {}).items():
            if (info or {}).get("target", "Package") == "Package":
                direct.add(dep.lower())
                if str((info or {}).get("suppressParent", "")).lower() == "all":
                    build_only.add(dep.lower())
    for _tfm, libs in (data.get("targets") or {}).items():
        by_name = {}
        for key, info in libs.items():
            n, _, v = key.partition("/")
            if info.get("type") == "project":
                r.first_party.add(n)
            elif info.get("type") == "package":
                by_name[n.lower()] = (n, v)
                r.node(n, v, dev=n.lower() in build_only, direct=n.lower() in direct)
        for key, info in libs.items():
            n, _, v = key.partition("/")
            if info.get("type") != "package":
                continue
            for dep in (info.get("dependencies") or {}):
                child = by_name.get(dep.lower())
                if child:
                    r.edges.add(((n, v), child))
    return r


# ----------------------------------------------------------------------------- runners
def _run(cmd, cwd, env=None):
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=TIMEOUT,
                          encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        tail = [l for l in (proc.stderr or proc.stdout).splitlines() if l.strip()][-3:]
        raise RuntimeError(" | ".join(tail) or f"exit {proc.returncode}")
    return proc.stdout


def _top_dirs(tree, root, markers):
    """Directories containing a marker file, excluding those nested inside another such directory."""
    hits = sorted({d for d, files in tree if markers & files}, key=len)
    tops = []
    for d in hits:
        if not any(d == t or d.startswith(t + os.sep) for t in tops):
            tops.append(d)
    return tops


def _apply(ctx, eco, base_dir, res: Resolved, manifest_path, label, log):
    base_rel = ctx.rel(base_dir)
    under = (lambda f: True) if base_rel in ("", ".") else (lambda f: f == base_rel or f.startswith(base_rel + "/"))
    removed = 0
    for k, c in list(ctx.components.items()):
        if c.ecosystem == eco and c.files and all(under(f) for f in c.files):
            del ctx.components[k]
            removed += 1
    for fp in res.first_party:
        ctx.first_party.add((eco, fp))
    comps = {}
    for (name, ver), info in res.nodes.items():
        comps[(name, ver)] = ctx.add(eco, name, ver, manifest_path, dev=info["dev"], direct=info["direct"])
    for p, ch in res.edges:
        if p in comps and ch in comps:
            ctx.edge(comps[p], comps[ch])
    ctx.manifests.append(f"{base_rel or '.'} [{label}]")
    log(f"  {label} in {base_rel or '.'}: {len(res.nodes)} resolved packages, {len(res.edges)} edges "
        f"(replaced {removed} manifest entries)")


def resolve_with_build_tools(ctx, tree, log):
    root = ctx.root
    tools = {t: shutil.which(t) for t in ("go", "mvn", "gradle", "dotnet")}
    found = [t for t, p in tools.items() if p]
    log("Build-tool resolution: " + (", ".join(found) if found else "no supported tools on PATH (go, mvn, gradle, dotnet)"))
    env = os.environ.copy()
    env.update({"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOWORK": "off", "GIT_TERMINAL_PROMPT": "0",
                "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1", "MAVEN_OPTS": env.get("MAVEN_OPTS", "")})

    def attempt(label, fn, d):
        try:
            fn(d)
        except (RuntimeError, subprocess.TimeoutExpired, OSError, ValueError) as e:
            msg = f"{label} failed in {ctx.rel(d) or '.'}: {str(e)[:300]}"
            ctx.warnings.append(msg)
            log("  warning: " + msg + " (falling back to manifest parsing)")

    if tools["go"]:
        def go(d):
            listing = _run([tools["go"], "list", "-m", "-json", "all"], d, env)
            graph = _run([tools["go"], "mod", "graph"], d, env)
            _apply(ctx, "Go", d, parse_go(listing, graph), os.path.join(d, "go.mod"), "go list -m all", log)
        for d in sorted({d for d, f in tree if "go.mod" in f}):
            attempt("go", go, d)

    if tools["mvn"]:
        def mvn(d):
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "tree.txt")
                _run([tools["mvn"], "-B", "-q", "-ntp", "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree",
                      f"-DoutputFile={out}", "-DappendOutput=true", "-DoutputType=text"], d, env)
                with open(out, encoding="utf-8", errors="replace") as fh:
                    res = parse_maven_tree(fh.read())
            _apply(ctx, "Maven", d, res, os.path.join(d, "pom.xml"), "mvn dependency:tree", log)
        for d in _top_dirs(tree, root, {"pom.xml"}):
            attempt("mvn", mvn, d)

    if tools["gradle"]:
        def gradle(d):
            with tempfile.TemporaryDirectory() as tmp:
                init = os.path.join(tmp, "oss-sbom.init.gradle")
                with open(init, "w", encoding="utf-8") as fh:
                    fh.write(GRADLE_INIT)
                text = _run([tools["gradle"], "-q", "--console=plain", "--no-daemon", "--init-script", init, "ossSbomDeps"], d, env)
            manifest = next((os.path.join(d, f) for f in ("build.gradle.kts", "build.gradle", "settings.gradle.kts", "settings.gradle")
                             if os.path.exists(os.path.join(d, f))), d)
            _apply(ctx, "Maven", d, parse_gradle_tree(text), manifest, "gradle dependencies", log)
        for d in _top_dirs(tree, root, {"settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"}):
            attempt("gradle", gradle, d)

    if tools["dotnet"]:
        def dotnet(d):
            targets = sorted(glob.glob(os.path.join(d, "*.sln")) + glob.glob(os.path.join(d, "*.slnx"))) or \
                sorted(glob.glob(os.path.join(d, "*.*proj")))
            if not targets:
                return
            for t in targets:
                _run([tools["dotnet"], "restore", t, "--nologo", "-v", "q"], d, env)
            merged = Resolved()
            assets = glob.glob(os.path.join(d, "**", "obj", "project.assets.json"), recursive=True)
            if not assets:
                raise RuntimeError("restore produced no project.assets.json")
            for a in assets:
                with open(a, encoding="utf-8") as fh:
                    one = parse_assets_json(json.load(fh))
                for k, info in one.nodes.items():
                    merged.node(*k, dev=info["dev"], direct=info["direct"])
                merged.edges |= one.edges
                merged.first_party |= one.first_party
            _apply(ctx, "NuGet", d, merged, targets[0], "dotnet restore", log)
        for d in _top_dirs(tree, root, {f for _, fs in tree for f in fs if f.endswith((".sln", ".slnx"))}) or \
                _top_dirs(tree, root, {f for _, fs in tree for f in fs if f.endswith((".csproj", ".fsproj", ".vbproj"))}):
            attempt("dotnet", dotnet, d)
