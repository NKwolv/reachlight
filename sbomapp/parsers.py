"""Find third-party open-source dependencies in a source tree.

Lockfiles are preferred (exact versions + dependency graph); manifests are a fallback.
First-party code (workspace packages, path/local dependencies, sibling modules) is excluded,
as are dependencies that do not come from a public package registry.
"""
from __future__ import annotations

import json
import os
from collections import defaultdict
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import quote

from .util import pep503, read_text, version_key

SKIP_DIRS = {
    ".git", "node_modules", "bower_components", "vendor", ".venv", "venv", "env", ".env", ".tox",
    "__pycache__", ".mypy_cache", ".pytest_cache", "site-packages", "dist", "build", "target",
    ".gradle", ".idea", ".vscode", ".next", ".nuxt", "out", "bin", "obj", ".terraform", "third_party",
}
ECOSYSTEMS = ["npm", "PyPI", "Go", "crates.io", "RubyGems", "Packagist", "Maven", "NuGet", "Pub", "SwiftURL", "Hex",
              "Git", "ConanCenter", "vcpkg", "Binary"]
CPP_ECOSYSTEMS = {"Git", "ConanCenter", "vcpkg", "Binary"}  # identified via headers/commits/binaries


@dataclass
class Component:
    ecosystem: str
    name: str
    version: str | None
    direct: bool | None = None
    dev: bool | None = None
    files: set = field(default_factory=set)
    deps: set = field(default_factory=set)
    license: str | None = None
    version_spec: str | None = None  # the declared range when no exact version is known
    extra: dict = field(default_factory=dict)  # detection evidence, hashes, commit, cpe, headers ...

    @property
    def key(self) -> str:
        return f"{self.ecosystem}|{self.name}|{self.version or ''}"

    @property
    def purl(self) -> str:
        return make_purl(self.ecosystem, self.name, self.version)


def make_purl(eco: str, name: str, version: str | None) -> str:
    q = lambda s: quote(s, safe="")
    v = f"@{q(version)}" if version else ""
    if eco == "npm":
        if name.startswith("@") and "/" in name:
            ns, n = name[1:].split("/", 1)
            return f"pkg:npm/%40{q(ns)}/{q(n)}{v}"
        return f"pkg:npm/{q(name)}{v}"
    if eco == "PyPI":
        return f"pkg:pypi/{q(pep503(name))}{v}"
    if eco == "Go":
        return "pkg:golang/" + "/".join(q(s) for s in name.split("/")) + v
    if eco == "crates.io":
        return f"pkg:cargo/{q(name)}{v}"
    if eco == "RubyGems":
        return f"pkg:gem/{q(name)}{v}"
    if eco == "Packagist":
        vendor, _, pkg = name.partition("/")
        return f"pkg:composer/{q(vendor)}/{q(pkg)}{v}"
    if eco == "Maven":
        g, _, a = name.partition(":")
        return f"pkg:maven/{q(g)}/{q(a)}{v}"
    if eco == "NuGet":
        return f"pkg:nuget/{q(name)}{v}"
    if eco == "Pub":
        return f"pkg:pub/{q(name.lower())}{v}"
    if eco == "Hex":
        return f"pkg:hex/{q(name.lower())}{v}"
    if eco == "Git":
        if name.startswith("github.com/") and name.count("/") >= 2:
            _, owner, repo = name.split("/", 2)
            return f"pkg:github/{q(owner.lower())}/{q(repo.lower())}{v}"
        return f"pkg:generic/{q(name.split('/')[-1])}{v}?vcs_url={quote('git+https://' + name, safe='')}"
    if eco == "ConanCenter":
        return f"pkg:conan/{q(name)}{v}"
    if eco in ("vcpkg", "Binary"):
        return f"pkg:generic/{q(name)}{v}"
    os_purl = _os_purl(eco, name, version)
    if os_purl:
        return os_purl
    if eco == "SwiftURL":
        ns, _, n = name.rpartition("/")
        return "pkg:swift/" + "/".join(q(x) for x in ns.split("/") if x) + f"/{q(n)}{v}"
    return f"pkg:generic/{q(name)}{v}"


def _os_purl(eco: str, name: str, version: str | None) -> str | None:
    q = lambda s: quote(s, safe="")
    v = f"@{q(version)}" if version else ""
    base, _, rel = eco.partition(":")
    kinds = {"Debian": ("deb", "debian"), "Ubuntu": ("deb", "ubuntu"), "Alpine": ("apk", "alpine"), "Wolfi": ("apk", "wolfi"),
             "Chainguard": ("apk", "chainguard"), "Rocky Linux": ("rpm", "rocky"), "AlmaLinux": ("rpm", "almalinux"),
             "openSUSE": ("rpm", "opensuse")}
    if base not in kinds:
        return None
    typ, ns = kinds[base]
    rel = rel.replace(":LTS", "").lstrip("v").replace("Leap ", "")
    distro = f"?distro={ns}-{q(rel)}" if rel and typ != "apk" else (f"?distro={q(rel)}" if rel else "")
    return f"pkg:{typ}/{ns}/{q(name)}{v}{distro}"


class ParseContext:
    def __init__(self, root: str):
        self.root = root
        self.components: dict[str, Component] = {}
        self.first_party: set[tuple[str, str]] = set()
        self.first_party_prefixes: dict[str, set[str]] = defaultdict(set)
        self.direct_names: dict[str, set[str]] = defaultdict(set)
        self.dev_direct_names: dict[str, set[str]] = defaultdict(set)
        self.graph_ecosystems: set[str] = set()
        self.excluded: list[dict] = []
        self.manifests: list[str] = []
        self.warnings: list[str] = []
        self.exclude_paths: set[str] = set()  # vendored/submodule dirs: third-party code, not first-party
        self.repo_url: str | None = None
        self.network: bool = True

    def rel(self, path: str) -> str:
        return os.path.relpath(path, self.root).replace("\\", "/")

    def norm(self, eco: str, name: str) -> str:
        if eco == "PyPI":
            return pep503(name)
        if eco in ("NuGet", "Packagist", "SwiftURL", "Hex", "Pub"):
            return name.lower()
        return name

    def add(self, eco, name, version, path, dev=None, direct=None, license=None, version_spec=None) -> Component:
        name = name.strip()
        if eco == "PyPI":
            name = pep503(name)
        version = (version or "").strip() or None
        c = Component(eco, name, version, direct=direct, dev=dev, license=license, version_spec=version_spec)
        existing = self.components.get(c.key)
        if existing:
            existing.files.add(self.rel(path))
            if direct is True or existing.direct is None:
                existing.direct = direct if direct is not None else existing.direct
            if dev is False or existing.dev is None:
                existing.dev = dev if dev is not None else existing.dev
            existing.license = existing.license or license
            return existing
        c.files.add(self.rel(path))
        self.components[c.key] = c
        return c

    def exclude(self, eco, name, version, reason, path):
        self.excluded.append({"ecosystem": eco, "name": name, "version": version or "", "reason": reason,
                              "file": self.rel(path)})

    def edge(self, src: Component, dst: Component):
        if src is not dst:
            src.deps.add(dst.key)
            self.graph_ecosystems.add(src.ecosystem)


def _read(path):
    return read_text(path)


def _json(path):
    return json.loads(_read(path))


def _toml(path):
    with open(path, "rb") as f:
        return tomllib.load(f)


def _license_str(val):
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        return val.get("type")
    if isinstance(val, list):
        parts = [_license_str(v) for v in val]
        parts = [p for p in parts if p]
        return " OR ".join(parts) if parts else None
    return None


# ----------------------------------------------------------------------------- npm
def parse_package_json(path, ctx: ParseContext, has_lock: bool):
    data = _json(path)
    if data.get("name"):
        ctx.first_party.add(("npm", data["name"]))
    sections = [("dependencies", False), ("optionalDependencies", False), ("peerDependencies", False),
                ("devDependencies", True)]
    for sec, is_dev in sections:
        for name, spec in (data.get(sec) or {}).items():
            spec = str(spec)
            (ctx.dev_direct_names if is_dev else ctx.direct_names)["npm"].add(name)
            if has_lock:
                continue
            if spec.startswith(("workspace:", "file:", "link:", "portal:")):
                ctx.first_party.add(("npm", name))
                continue
            if spec.startswith(("git", "github:", "http:", "https:")) or "/" in spec and not spec.startswith("npm:"):
                ctx.exclude("npm", name, spec, "non-registry source (git/url)", path)
                continue
            if spec.startswith("npm:"):
                continue
            exact = re.fullmatch(r"=?v?(\d+\.\d+\.\d+(?:[-+][\w.\-]+)?)", spec.strip())
            ctx.add("npm", name, exact.group(1) if exact else None, path, dev=is_dev, direct=True,
                    version_spec=None if exact else spec)


def parse_package_lock(path, ctx: ParseContext):
    data = _json(path)
    pkgs = data.get("packages")
    if pkgs:
        by_path: dict[str, Component] = {}
        for p, info in pkgs.items():
            if p == "":
                if info.get("name"):
                    ctx.first_party.add(("npm", info["name"]))
                continue
            if "node_modules/" not in p:  # workspace member
                if info.get("name"):
                    ctx.first_party.add(("npm", info["name"]))
                continue
            name = info.get("name") or p.rsplit("node_modules/", 1)[1]
            if info.get("link"):
                ctx.first_party.add(("npm", name))
                continue
            ver = info.get("version")
            resolved = info.get("resolved") or ""
            if resolved and not resolved.startswith(("http://", "https://")):
                ctx.exclude("npm", name, ver, f"non-registry source ({resolved.split(':')[0]})", path)
                continue
            if not ver:
                continue
            c = ctx.add("npm", name, ver, path, dev=bool(info.get("dev") or info.get("devOptional")),
                        license=_license_str(info.get("license")))
            if info.get("hasInstallScript"):
                c.extra["install_script"] = True
            by_path[p] = c

        def resolve(base, dep):
            while True:
                cand = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
                if cand in by_path:
                    return by_path[cand]
                if not base:
                    return None
                i = base.rfind("/node_modules/")
                base = "" if i == -1 else base[:i]

        for p, info in pkgs.items():
            src = by_path.get(p)
            deps = {}
            for sec in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
                deps.update(info.get(sec) or {})
            for dep in deps:
                dst = resolve(p, dep)
                if dst is None:
                    continue
                if src is not None:
                    ctx.edge(src, dst)
                elif "node_modules/" not in p:  # root or workspace => direct
                    dst.direct = True
        return

    def walk(deps):  # lockfileVersion 1
        for name, info in (deps or {}).items():
            ver = str(info.get("version", ""))
            if ver.startswith(("file:", "link:", "git", "github:")) or "://" in ver:
                ctx.exclude("npm", name, ver, "non-registry source", path)
            elif ver:
                ctx.add("npm", name, ver, path, dev=bool(info.get("dev")))
            walk(info.get("dependencies"))
    walk(data.get("dependencies"))


_YARN_KV = re.compile(r'^"?([^"]+?)"?:?\s+"?(.*?)"?$')


def _spec_name(spec: str) -> str:
    i = spec.find("@", 1)
    return spec[:i] if i > 0 else spec


def parse_yarn_lock(path, ctx: ParseContext):
    text = _read(path)
    berry = "__metadata:" in text
    entries, cur, section = [], None, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if indent == 0:
            cur = None
            if s.endswith(":") and not s.startswith("__metadata"):
                specs = [x.strip().strip('"') for x in s[:-1].split(",")]
                cur = {"specs": specs, "deps": {}, "version": None, "resolved": "", "resolution": ""}
                entries.append(cur)
            continue
        if cur is None:
            continue
        if indent == 2:
            section = None
            if s.endswith(":"):
                section = s[:-1]
                continue
            m = _YARN_KV.match(s)
            if m:
                cur[m.group(1)] = m.group(2)
        elif indent == 4 and section in ("dependencies", "optionalDependencies"):
            m = _YARN_KV.match(s)
            if m:
                cur["deps"][m.group(1)] = m.group(2)

    descriptors: dict[str, Component] = {}
    pending = []
    for e in entries:
        name = _spec_name(e["specs"][0])
        ver = e.get("version")
        res = e.get("resolution", "")
        if any(t in res for t in ("@workspace:", "@link:", "@portal:")) or "@workspace:" in e["specs"][0]:
            ctx.first_party.add(("npm", name))
            continue
        if "@file:" in res or (e.get("resolved") and not e["resolved"].startswith(("http://", "https://"))):
            ctx.exclude("npm", name, ver, "non-registry source", path)
            continue
        if "@git" in res or "@https:" in res or "@http:" in res:
            ctx.exclude("npm", name, ver, "non-registry source (git/url)", path)
            continue
        if not ver:
            continue
        c = ctx.add("npm", name, ver, path)
        for spec in e["specs"]:
            descriptors[spec] = c
        pending.append((c, e["deps"]))
    for c, deps in pending:
        for dname, rng in deps.items():
            dst = descriptors.get(f"{dname}@{rng}") or descriptors.get(f"{dname}@npm:{rng}")
            if dst:
                ctx.edge(c, dst)


def _yaml_map(text: str) -> dict:
    """Minimal YAML reader for lockfiles: nested block mappings with scalar values (sequences ignored)."""
    root: dict = {}
    stack = [(-1, root)]
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("- ") or stripped == "-":
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        m = re.match(r"""^('(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^:'"][^:]*?|[^:]+?):(?:\s+(.*))?$""", stripped)
        if not m:
            continue
        key, val = m.group(1), m.group(2)
        if key[:1] in "'\"" and key[-1:] == key[:1]:
            key = key[1:-1]
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        if val is None or val.strip() == "" or val.strip().startswith(("|", ">")) and len(val.strip()) <= 2:
            child: dict = {}
            parent[key] = child
            stack.append((indent, child))
        else:
            v = re.split(r"\s+#", val.strip(), 1)[0].strip()
            if len(v) >= 2 and v[0] in "'\"" and v[-1] == v[0]:
                v = v[1:-1]
            parent[key] = v
    return root


def _pnpm_key(k: str, major: int):
    k = k.strip("'\"").lstrip("/").split("(")[0]
    if major < 6:
        name, _, ver = k.rpartition("/")
        return name, ver.split("_")[0]
    i = k.rfind("@")
    return (k[:i], k[i + 1:]) if i > 0 else (None, None)


def parse_pnpm_lock(path, ctx: ParseContext):
    text = _read(path)
    m = re.search(r"^lockfileVersion:\s*'?(\d+)", text, re.M)
    major = int(m.group(1)) if m else 9
    data = _yaml_map(text)
    by_base: dict[str, Component] = {}
    for k, info in (data.get("packages") or {}).items():
        info = info if isinstance(info, dict) else {}
        res = str(info.get("resolution", ""))
        if any(t in k for t in ("link:", "file:", "://", "codeload.")) or any(t in res for t in ("tarball:", "directory:", "repo:")):
            ctx.exclude("npm", info.get("name") or k, info.get("version", ""), "non-registry source", path)
            continue
        name, ver = _pnpm_key(k, major)
        if info.get("name") and info.get("version"):  # aliased/tarball entries carry explicit name/version
            name, ver = info["name"], info["version"]
        if not name or not ver or not re.match(r"^\d", ver):
            continue
        dev = {"true": True, "false": False}.get(str(info.get("dev", "")).lower())
        c = ctx.add("npm", name, ver, path, dev=dev)
        by_base[f"{name}@{ver}"] = c

    def target(dname, dver):
        dver = str(dver.get("version", "")) if isinstance(dver, dict) else str(dver)
        if dver.startswith(("link:", "file:")):
            return None
        if dver.startswith("/") or ("@" in dver[1:] and not re.match(r"^\d", dver)):
            n, v = _pnpm_key(dver, major)
            return by_base.get(f"{n}@{v}")
        v = dver.split("(")[0].split("_")[0]
        return by_base.get(f"{dname}@{v}")

    edges_src = data.get("snapshots") or data.get("packages") or {}
    for k, info in edges_src.items():
        if not isinstance(info, dict):
            continue
        name, ver = _pnpm_key(k, major)
        src = by_base.get(f"{name}@{ver}")
        if not src:
            continue
        for sec in ("dependencies", "optionalDependencies"):
            for dname, dver in (info.get(sec) or {}).items():
                dst = target(dname, dver)
                if dst:
                    ctx.edge(src, dst)

    importers = data.get("importers") or {".": data}
    for _imp_path, imp in importers.items():
        if not isinstance(imp, dict):
            continue
        for sec, dev in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
            for dname, dver in (imp.get(sec) or {}).items():
                dst = target(dname, dver)
                if dst:
                    dst.direct = True
                    if dst.dev is None or not dev:
                        dst.dev = dev if dst.dev is None else (dst.dev and dev)
                (ctx.dev_direct_names if dev else ctx.direct_names)["npm"].add(dname)


def parse_bun_lock(path, ctx: ParseContext):
    """bun.lock (Bun >= 1.2 text lockfile, JSON with trailing commas)."""
    text = re.sub(r",(\s*[}\]])", r"\1", _read(path))
    data = json.loads(text)
    for ws in (data.get("workspaces") or {}).values():
        if ws.get("name"):
            ctx.first_party.add(("npm", ws["name"]))
        for sec, dev in (("dependencies", False), ("optionalDependencies", False), ("peerDependencies", False), ("devDependencies", True)):
            for n in ws.get(sec) or {}:
                (ctx.dev_direct_names if dev else ctx.direct_names)["npm"].add(n)
    by_key: dict[str, Component] = {}
    for key, entry in (data.get("packages") or {}).items():
        if not isinstance(entry, list) or not entry:
            continue
        ident = str(entry[0])
        i = ident.rfind("@")
        name, ver = (ident[:i], ident[i + 1:]) if i > 0 else (ident, "")
        if ver.startswith("workspace:") or ver.startswith(("link:", "file:")):
            ctx.first_party.add(("npm", name))
            continue
        if ver.startswith(("github:", "git+", "git:", "http")) or not re.match(r"^\d", ver):
            ctx.exclude("npm", name, ver, "non-registry source", path)
            continue
        by_key[key] = ctx.add("npm", name, ver, path)
    for key, entry in (data.get("packages") or {}).items():
        src = by_key.get(key)
        meta = next((e for e in entry[1:] if isinstance(e, dict)), {}) if isinstance(entry, list) else {}
        if not src:
            continue
        for sec in ("dependencies", "optionalDependencies"):
            for dname in meta.get(sec) or {}:
                parts = key.split("/")
                dst = None
                while parts and dst is None:  # nested install first, then hoisted
                    dst = by_key.get("/".join(parts) + "/" + dname)
                    parts = parts[:-1]
                dst = dst or by_key.get(dname)
                if dst:
                    ctx.edge(src, dst)


# ----------------------------------------------------------------------------- Python
_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(===|==|~=|>=|<=|!=|>|<)?\s*([^;\s#,]*)")


def parse_requirements(path, ctx: ParseContext):
    raw = _read(path).replace("\\\n", " ")
    compiled = re.search(r"^\s*#\s+via\b", raw, re.M) is not None
    current, via = None, []

    def flush():
        if current is None:
            return
        comp, cur_name = current
        if compiled:
            txt = " ".join(via)
            is_direct = bool(re.search(r"-r |-c |\.in\b|pyproject\.toml|setup\.(py|cfg)", txt))
            if comp:
                comp.direct = True if is_direct else (comp.direct or False)
            if is_direct:
                ctx.direct_names["PyPI"].add(pep503(cur_name))
        else:
            ctx.direct_names["PyPI"].add(pep503(cur_name))

    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("#"):
            if current is not None:
                via.append(s.lstrip("# ").replace("via", "", 1))
            continue
        if not s:
            continue
        flush()
        current, via = None, []
        if s.startswith(("-", "git+", "http:", "https:", "file:", ".", "/")) or " @ " in s:
            if " @ " in s:
                ctx.exclude("PyPI", s.split(" @ ")[0].strip(), "", "direct URL / VCS reference", path)
            continue
        m = _REQ.match(s)
        if not m:
            continue
        name, op, ver = m.group(1), m.group(3), m.group(4)
        if op in ("==", "===") and ver and "*" not in ver:
            comp = ctx.add("PyPI", name, ver, path)
        else:
            comp = ctx.add("PyPI", name, None, path, version_spec=(op or "") + (ver or "") or "*")
        current = (comp, name)
    flush()


def _pep508_name(spec: str):
    m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    return pep503(m.group(1)) if m else None


def parse_pyproject(path, ctx: ParseContext, has_lock: bool):
    data = _toml(path)
    proj = data.get("project") or {}
    poetry = (data.get("tool") or {}).get("poetry") or {}
    for n in (proj.get("name"), poetry.get("name")):
        if n:
            ctx.first_party.add(("PyPI", pep503(n)))
    prod, dev = [], []
    prod += [s for s in proj.get("dependencies") or [] if isinstance(s, str)]
    for specs in (proj.get("optional-dependencies") or {}).values():
        prod += [s for s in specs if isinstance(s, str)]
    for specs in (data.get("dependency-groups") or {}).values():
        dev += [s for s in specs if isinstance(s, str)]
    poetry_deps = dict(poetry.get("dependencies") or {})
    poetry_dev = dict(poetry.get("dev-dependencies") or {})
    for g in (poetry.get("group") or {}).values():
        poetry_dev.update(g.get("dependencies") or {})
    for name, spec in poetry_deps.items():
        if name.lower() != "python":
            prod.append(f"{name}{_poetry_spec(spec)}")
    for name, spec in poetry_dev.items():
        dev.append(f"{name}{_poetry_spec(spec)}")
    for specs, is_dev in ((prod, False), (dev, True)):
        for spec in specs:
            n = _pep508_name(spec)
            if not n:
                continue
            (ctx.dev_direct_names if is_dev else ctx.direct_names)["PyPI"].add(n)
            if has_lock:
                continue
            if "@" in spec and "://" in spec or spec.endswith("{path}"):
                ctx.exclude("PyPI", n, "", "direct URL / path reference", path)
                continue
            m = re.search(r"===?\s*([\w.!+\-]+)\s*(;|$|,)", spec)
            if m and "*" not in m.group(1) and "," not in spec:
                ctx.add("PyPI", n, m.group(1), path, dev=is_dev, direct=True)
            else:
                ctx.add("PyPI", n, None, path, dev=is_dev, direct=True,
                        version_spec=spec[len(re.match(r"^\s*[A-Za-z0-9._-]+", spec).group(0)):].strip() or "*")


def _poetry_spec(spec):
    if isinstance(spec, str):
        s = spec.strip()
        return f"=={s}" if re.fullmatch(r"\d[\w.]*", s) else f" {s}"
    if isinstance(spec, dict):
        if "path" in spec or "git" in spec or "url" in spec:
            return " {path}"
        return _poetry_spec(spec.get("version", "*"))
    return ""


def parse_poetry_lock(path, ctx: ParseContext):
    data = _toml(path)
    by_name, pending = {}, []
    for p in data.get("package") or []:
        name, ver = p.get("name"), p.get("version")
        src = (p.get("source") or {}).get("type")
        if src in ("directory", "file"):
            ctx.first_party.add(("PyPI", pep503(name)))
            continue
        if src in ("git", "url"):
            ctx.exclude("PyPI", name, ver, f"non-registry source ({src})", path)
            continue
        groups = p.get("groups")
        dev = p.get("category") == "dev" or (bool(groups) and "main" not in groups)
        c = ctx.add("PyPI", name, ver, path, dev=dev if ("category" in p or groups) else None)
        by_name[pep503(name)] = c
        pending.append((c, p.get("dependencies") or {}))
    for c, deps in pending:
        for d in deps:
            if pep503(d) in by_name:
                ctx.edge(c, by_name[pep503(d)])


def parse_uv_lock(path, ctx: ParseContext):
    data = _toml(path)
    by_name, pending = {}, []
    for p in data.get("package") or []:
        name, ver, src = p.get("name"), p.get("version"), p.get("source") or {}
        if any(k in src for k in ("editable", "virtual", "directory", "path")):
            ctx.first_party.add(("PyPI", pep503(name)))
            for d in p.get("dependencies") or []:
                ctx.direct_names["PyPI"].add(pep503(d.get("name", "")))
            for group in list((p.get("dev-dependencies") or {}).values()) + list((p.get("optional-dependencies") or {}).values()):
                for d in group:
                    ctx.dev_direct_names["PyPI"].add(pep503(d.get("name", "")))
            continue
        if "git" in src or "url" in src:
            ctx.exclude("PyPI", name, ver, "non-registry source", path)
            continue
        c = ctx.add("PyPI", name, ver, path)
        by_name.setdefault(pep503(name), c)
        pending.append((c, p.get("dependencies") or []))
    for c, deps in pending:
        for d in deps:
            dst = by_name.get(pep503(d.get("name", "")))
            if dst:
                ctx.edge(c, dst)


def parse_pipfile_lock(path, ctx: ParseContext):
    data = _json(path)
    for sec, dev in (("default", False), ("develop", True)):
        for name, info in (data.get(sec) or {}).items():
            ver = str(info.get("version", "")).lstrip("=")
            if "git" in info or "path" in info or "file" in info:
                ctx.exclude("PyPI", name, ver, "non-registry source", path)
                continue
            ctx.add("PyPI", name, ver or None, path, dev=dev)
    pipfile = os.path.join(os.path.dirname(path), "Pipfile")
    if os.path.exists(pipfile):
        try:
            pf = _toml(pipfile)
            for n in (pf.get("packages") or {}):
                ctx.direct_names["PyPI"].add(pep503(n))
            for n in (pf.get("dev-packages") or {}):
                ctx.dev_direct_names["PyPI"].add(pep503(n))
        except (tomllib.TOMLDecodeError, OSError):
            pass


# ----------------------------------------------------------------------------- Go
def parse_go_mod(path, ctx: ParseContext):
    text = _read(path)
    m = re.search(r"^module\s+(\S+)", text, re.M)
    if m:
        mod = m.group(1).strip('"')
        ctx.first_party.add(("Go", mod))
        ctx.first_party_prefixes["Go"].add(mod)
    replaces = {}
    for rm in re.finditer(r"^\s*(?:replace\s+)?(\S+)(?:\s+(v\S+))?\s+=>\s+(\S+)(?:\s+(v\S+))?", text, re.M):
        replaces[rm.group(1)] = (rm.group(3), rm.group(4))
    requires = []
    in_block = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("require ("):
            in_block = True
            continue
        if in_block and s.startswith(")"):
            in_block = False
            continue
        if in_block or s.startswith("require "):
            body = s[len("require "):] if s.startswith("require ") else s
            mm = re.match(r"^(\S+)\s+(v\S+)(.*)$", body)
            if mm:
                requires.append((mm.group(1), mm.group(2), "// indirect" in mm.group(3)))
    # Before Go 1.17, go.mod omits indirect dependencies. go.sum entries with a full module hash (not just
    # "/go.mod") are modules whose code was downloaded for the build; take the highest version of each (MVS).
    gv = re.search(r"^go\s+(\d+)\.(\d+)", text, re.M)
    gosum = os.path.join(os.path.dirname(path), "go.sum")
    if gv and (int(gv.group(1)), int(gv.group(2))) < (1, 17) and os.path.exists(gosum):
        listed = {m for m, _, _ in requires}
        best: dict[str, str] = {}
        for line in _read(gosum).splitlines():
            parts = line.split()
            if len(parts) == 3 and not parts[1].endswith("/go.mod") and parts[0] not in listed:
                cur = best.get(parts[0])
                if cur is None or version_key(parts[1]) > version_key(cur):
                    best[parts[0]] = parts[1]
        requires += [(m, v, True) for m, v in best.items()]
        if best:
            ctx.manifests.append(ctx.rel(gosum))
    for mod, ver, indirect in requires:
        if mod in replaces:
            new, newver = replaces[mod]
            if new.startswith((".", "/")) or re.match(r"^[A-Za-z]:\\", new):
                ctx.first_party.add(("Go", mod))
                continue
            mod, ver = new, newver or ver
        ctx.add("Go", mod, ver, path, direct=not indirect)


# ----------------------------------------------------------------------------- Rust
def parse_cargo_lock(path, ctx: ParseContext):
    data = _toml(path)
    by_name, by_nv, pending = {}, {}, []
    for p in data.get("package") or []:
        name, ver, src = p.get("name"), p.get("version"), p.get("source")
        if not src:
            ctx.first_party.add(("crates.io", name))
            pending.append((None, p.get("dependencies") or []))
            continue
        if not src.startswith(("registry+", "sparse+")):
            ctx.exclude("crates.io", name, ver, "non-registry source (git)", path)
            continue
        c = ctx.add("crates.io", name, ver, path)
        by_name.setdefault(name, []).append(c)
        by_nv[(name, ver)] = c
        pending.append((c, p.get("dependencies") or []))
    for c, deps in pending:
        for d in deps:
            parts = d.split(" ")
            dst = by_nv.get((parts[0], parts[1])) if len(parts) > 1 else (by_name.get(parts[0]) or [None])[0]
            if dst is None:
                continue
            if c is None:
                dst.direct = True
            else:
                ctx.edge(c, dst)


# ----------------------------------------------------------------------------- Ruby
def parse_gemfile_lock(path, ctx: ParseContext):
    section, current, by_name, pending = None, None, {}, []
    for line in _read(path).splitlines():
        if not line.strip():
            continue
        if not line.startswith(" "):
            section = line.strip()
            continue
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if section == "DEPENDENCIES" and indent == 2:
            ctx.direct_names["RubyGems"].add(s.split(" ")[0].rstrip("!"))
            continue
        if section in ("GEM", "GIT", "PATH") and indent == 4:
            m = re.match(r"^(\S+) \(([^)]+)\)", s)
            if not m:
                continue
            name, ver = m.group(1), m.group(2)
            ver = re.sub(r"-(x86|x64|arm|aarch|universal|java|mingw|mswin|darwin|linux|musl).*$", "", ver)
            if section == "PATH":
                ctx.first_party.add(("RubyGems", name))
                current = None
            elif section == "GIT":
                ctx.exclude("RubyGems", name, ver, "non-registry source (git)", path)
                current = None
            else:
                current = ctx.add("RubyGems", name, ver, path)
                by_name[name] = current
                pending.append((current, []))
        elif section == "GEM" and indent == 6 and current is not None:
            pending[-1][1].append(s.split(" ")[0])
    for c, deps in pending:
        for d in deps:
            if d in by_name:
                ctx.edge(c, by_name[d])


# ----------------------------------------------------------------------------- PHP
def parse_composer_lock(path, ctx: ParseContext):
    data = _json(path)
    by_name, pending = {}, []
    for sec, dev in (("packages", False), ("packages-dev", True)):
        for p in data.get(sec) or []:
            name, ver = p.get("name", ""), str(p.get("version", "")).lstrip("vV")
            if (p.get("dist") or {}).get("type") == "path":
                ctx.first_party.add(("Packagist", name.lower()))
                continue
            if ver.startswith("dev-") or not ver:
                ctx.exclude("Packagist", name, ver, "unreleased branch (dev-*)", path)
                continue
            c = ctx.add("Packagist", name.lower(), ver, path, dev=dev, license=_license_str(p.get("license")))
            by_name[name.lower()] = c
            pending.append((c, p.get("require") or {}))
    for c, deps in pending:
        for d in deps:
            if d.lower() in by_name:
                ctx.edge(c, by_name[d.lower()])


def parse_composer_json(path, ctx: ParseContext):
    data = _json(path)
    if data.get("name"):
        ctx.first_party.add(("Packagist", data["name"].lower()))
    for sec, dev in (("require", False), ("require-dev", True)):
        for name in data.get(sec) or {}:
            if "/" in name:
                (ctx.dev_direct_names if dev else ctx.direct_names)["Packagist"].add(name.lower())


# ----------------------------------------------------------------------------- Java
def _strip_ns(root):
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def _txt(el, tag):
    x = el.find(tag)
    return x.text.strip() if x is not None and x.text else None


def parse_poms(paths, ctx: ParseContext):
    poms, props = [], {}
    for path in paths:
        try:
            root = _strip_ns(ET.parse(path).getroot())  # nosec B314 - expat blocks entity expansion; no external entities
        except ET.ParseError as e:
            ctx.warnings.append(f"{ctx.rel(path)}: {e}")
            continue
        g = _txt(root, "groupId") or _txt(root, "parent/groupId")
        a = _txt(root, "artifactId")
        v = _txt(root, "version") or _txt(root, "parent/version")
        if g and a:
            ctx.first_party.add(("Maven", f"{g}:{a}"))
            ctx.first_party_prefixes["Maven"].add(g)
        for k, val in (("project.groupId", g), ("project.version", v), ("project.artifactId", a)):
            if val:
                props.setdefault(k, val)
        pe = root.find("properties")
        if pe is not None:
            for child in pe:
                if isinstance(child.tag, str) and child.text:
                    props.setdefault(child.tag, child.text.strip())
        poms.append((path, root))

    def subst(s):
        for _ in range(5):
            if not s or "${" not in s:
                break
            s = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), s)
        return s

    managed = {}
    for _, root in poms:
        for d in root.findall("dependencyManagement/dependencies/dependency"):
            g, a, v = subst(_txt(d, "groupId")), subst(_txt(d, "artifactId")), subst(_txt(d, "version"))
            if g and a and v:
                managed[f"{g}:{a}"] = v
    for path, root in poms:
        for d in root.findall("dependencies/dependency") + root.findall("profiles/profile/dependencies/dependency"):
            g, a = subst(_txt(d, "groupId")), subst(_txt(d, "artifactId"))
            if not g or not a:
                continue
            coord = f"{g}:{a}"
            raw_v = _txt(d, "version")
            if ("Maven", coord) in ctx.first_party or (raw_v and "project.version" in raw_v):
                continue
            v = subst(raw_v) or managed.get(coord)
            scope = (_txt(d, "scope") or "compile").lower()
            dev = scope == "test"
            if v and "${" not in v and not re.match(r"^[\[(]", v):
                ctx.add("Maven", coord, v, path, dev=dev, direct=True)
            else:
                ctx.add("Maven", coord, None, path, dev=dev, direct=True, version_spec=raw_v or "(managed elsewhere)")


_GRADLE_DEP = re.compile(
    r"""\b(implementation|api|compile|runtimeOnly|compileOnly|testImplementation|testRuntimeOnly|testCompileOnly|kapt|ksp|annotationProcessor|classpath)\s*\(?\s*['"]([^'":\s]+):([^'":\s]+):([^'"@:\s]+)['"]""")


def parse_gradle(path, ctx: ParseContext):
    for m in _GRADLE_DEP.finditer(_read(path)):
        conf, g, a, v = m.groups()
        dev = conf.startswith("test")
        if "$" in v or "+" in v:
            ctx.add("Maven", f"{g}:{a}", None, path, dev=dev, direct=True, version_spec=v)
        else:
            ctx.add("Maven", f"{g}:{a}", v, path, dev=dev, direct=True)


def parse_gradle_lockfile(path, ctx: ParseContext):
    for line in _read(path).splitlines():
        m = re.match(r"^([^#:\s]+):([^:\s]+):([^=\s]+)=(.*)$", line.strip())
        if m:
            confs = m.group(4)
            dev = bool(confs) and all("test" in c.lower() for c in confs.split(","))
            ctx.add("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), path, dev=dev)


def parse_version_catalog(path, ctx: ParseContext):
    data = _toml(path)
    versions = data.get("versions") or {}
    for _alias, lib in (data.get("libraries") or {}).items():
        if isinstance(lib, str):
            parts = lib.split(":")
            if len(parts) == 3:
                ctx.add("Maven", f"{parts[0]}:{parts[1]}", parts[2], path, direct=True)
            continue
        module = lib.get("module") or (f"{lib.get('group')}:{lib.get('name')}" if lib.get("group") else None)
        if not module:
            continue
        ver = lib.get("version")
        if isinstance(ver, dict):
            ver = versions.get(ver.get("ref")) if ver.get("ref") else ver.get("strictly") or ver.get("require")
        if isinstance(ver, dict):
            ver = ver.get("strictly") or ver.get("require")
        if ver:
            ctx.add("Maven", module, str(ver), path, direct=True)
        else:
            ctx.add("Maven", module, None, path, direct=True, version_spec="(unspecified)")


# ----------------------------------------------------------------------------- .NET
def parse_nuget_lock(path, ctx: ParseContext):
    data = _json(path)
    for _tfm, deps in (data.get("dependencies") or {}).items():
        for name, info in deps.items():
            t = info.get("type", "")
            if t == "Project":
                ctx.first_party.add(("NuGet", name.lower()))
                continue
            if info.get("resolved"):
                ctx.add("NuGet", name, info["resolved"], path, direct=t == "Direct")


def parse_csproj(path, ctx: ParseContext, central: dict):
    try:
        root = _strip_ns(ET.parse(path).getroot())  # nosec B314 - expat blocks entity expansion; no external entities
    except ET.ParseError as e:
        ctx.warnings.append(f"{ctx.rel(path)}: {e}")
        return
    ctx.first_party.add(("NuGet", os.path.splitext(os.path.basename(path))[0].lower()))
    for ref in root.iter("PackageReference"):
        name = ref.get("Include") or ref.get("Update")
        if not name:
            continue
        ver = ref.get("Version") or _txt(ref, "Version") or central.get(name.lower())
        if ver and re.fullmatch(r"[\d][\w.\-+]*", ver):
            ctx.add("NuGet", name, ver, path, direct=True)
        else:
            ctx.add("NuGet", name, None, path, direct=True, version_spec=ver or "(unspecified)")
    for ref in root.iter("ProjectReference"):
        inc = ref.get("Include") or ""
        ctx.first_party.add(("NuGet", os.path.splitext(os.path.basename(inc.replace("\\", "/")))[0].lower()))


def parse_packages_config(path, ctx: ParseContext):
    try:
        root = ET.parse(path).getroot()  # nosec B314 - expat blocks entity expansion; no external entities
    except ET.ParseError:
        return
    for p in root.iter("package"):
        if p.get("id") and p.get("version"):
            ctx.add("NuGet", p.get("id"), p.get("version"), path, direct=True,
                    dev=p.get("developmentDependency") == "true")


# ----------------------------------------------------------------------------- manifest fallbacks
def parse_cargo_toml(path, ctx: ParseContext):
    data = _toml(path)
    if (data.get("package") or {}).get("name"):
        ctx.first_party.add(("crates.io", data["package"]["name"]))
    tables = [(data.get("dependencies"), False), (data.get("build-dependencies"), False), (data.get("dev-dependencies"), True),
              ((data.get("workspace") or {}).get("dependencies"), False)]
    for tgt in (data.get("target") or {}).values():
        tables += [(tgt.get("dependencies"), False), (tgt.get("dev-dependencies"), True), (tgt.get("build-dependencies"), False)]
    for table, dev in tables:
        for alias, spec in (table or {}).items():
            spec = {"version": spec} if isinstance(spec, str) else (spec or {})
            name = spec.get("package", alias)
            if spec.get("workspace"):
                continue
            if "path" in spec:
                ctx.first_party.add(("crates.io", name))
                continue
            if "git" in spec:
                ctx.exclude("crates.io", name, spec.get("rev") or spec.get("tag") or "", "non-registry source (git)", path)
                continue
            (ctx.dev_direct_names if dev else ctx.direct_names)["crates.io"].add(name)
            v = str(spec.get("version", "*"))
            exact = re.fullmatch(r"=\s*(\d+\.\d+\.\d+\S*)", v)
            ctx.add("crates.io", name, exact.group(1) if exact else None, path, dev=dev, direct=True,
                    version_spec=None if exact else v)


def parse_gemfile(path, ctx: ParseContext):
    dev_depth, stack = 0, []
    for line in _read(path).splitlines():
        s = line.strip()
        if s.startswith("#") or not s:
            continue
        g = re.match(r"^group\s+(.+?)\s+do\b", s)
        if g:
            is_dev = not re.search(r":(default|production)\b", g.group(1))
            stack.append(is_dev)
            dev_depth += is_dev
            continue
        if re.match(r"^(platforms?|source|install_if)\b.*\bdo\b", s):
            stack.append(False)
            continue
        if s == "end" and stack:
            dev_depth -= stack.pop()
            continue
        m = re.match(r"""^gem\s+['"]([^'"]+)['"]\s*(.*)$""", s)
        if not m:
            continue
        name, rest = m.group(1), m.group(2)
        dev = dev_depth > 0 or bool(re.search(r"group[s]?:\s*\[?\s*:(development|test)", rest))
        if re.search(r"\b(path|git|github|gist|bitbucket):", rest):
            ctx.exclude("RubyGems", name, "", "non-registry source (git/path)", path)
            continue
        (ctx.dev_direct_names if dev else ctx.direct_names)["RubyGems"].add(name)
        vers = re.findall(r"""['"]([^'"]+)['"]""", rest.split("require:")[0])
        exact = next((re.sub(r"^=\s*", "", v) for v in vers if re.fullmatch(r"=?\s*\d+(\.\d+)*", v.strip())), None)
        ctx.add("RubyGems", name, exact, path, dev=dev, direct=True,
                version_spec=None if exact else (", ".join(vers) or "*"))


def _add_pep508(spec, path, ctx, dev=False):
    n = _pep508_name(spec)
    if not n:
        return
    (ctx.dev_direct_names if dev else ctx.direct_names)["PyPI"].add(n)
    if " @ " in spec or "://" in spec:
        ctx.exclude("PyPI", n, "", "direct URL / VCS reference", path)
        return
    m = re.search(r"===?\s*([\w.!+\-]+)\s*(;|$)", spec)
    rest = spec[len(re.match(r"^\s*[A-Za-z0-9._-]+(\[[^\]]*\])?", spec).group(0)):].strip()
    if m and "," not in rest:
        ctx.add("PyPI", n, m.group(1), path, dev=dev, direct=True)
    else:
        ctx.add("PyPI", n, None, path, dev=dev, direct=True, version_spec=rest or "*")


def parse_setup_cfg(path, ctx: ParseContext):
    import configparser
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(_read(path))
    if cp.has_option("metadata", "name"):
        ctx.first_party.add(("PyPI", pep503(cp.get("metadata", "name"))))
    if cp.has_option("options", "install_requires"):
        for spec in cp.get("options", "install_requires").splitlines():
            if spec.strip() and not spec.strip().startswith("#"):
                _add_pep508(spec.strip(), path, ctx)
    if cp.has_section("options.extras_require"):
        for extra, val in cp.items("options.extras_require"):
            for spec in val.splitlines():
                if spec.strip():
                    _add_pep508(spec.strip(), path, ctx, dev=extra in ("dev", "test", "tests", "testing", "docs", "lint"))


def parse_setup_py(path, ctx: ParseContext):
    """Static read of literal install_requires=[...] lists only; setup.py is never executed."""
    text = _read(path)
    m = re.search(r"""\bname\s*=\s*['"]([^'"]+)['"]""", text)
    if m:
        ctx.first_party.add(("PyPI", pep503(m.group(1))))
    for block in re.finditer(r"install_requires\s*=\s*\[([^\]]*)\]", text, re.S):
        for spec in re.findall(r"""['"]([^'"]+)['"]""", block.group(1)):
            _add_pep508(spec, path, ctx)


# ----------------------------------------------------------------------------- Dart / Flutter
def parse_pubspec_lock(path, ctx: ParseContext):
    data = _yaml_map(_read(path))
    for name, info in (data.get("packages") or {}).items():
        if not isinstance(info, dict):
            continue
        src, ver, kind = info.get("source", ""), info.get("version", ""), info.get("dependency", "")
        if src == "sdk":
            continue  # Flutter/Dart SDK packages ship with the toolchain
        if src == "path":
            ctx.first_party.add(("Pub", name))
            continue
        if src != "hosted":
            ctx.exclude("Pub", name, ver, f"non-registry source ({src or 'unknown'})", path)
            continue
        direct = kind.startswith("direct")
        ctx.add("Pub", name, ver, path, direct=direct, dev=("dev" in kind) if direct else None)


def parse_pubspec_yaml(path, ctx: ParseContext, has_lock: bool):
    data = _yaml_map(_read(path))
    if data.get("name"):
        ctx.first_party.add(("Pub", data["name"]))
    for sec, dev in (("dependencies", False), ("dev_dependencies", True)):
        for name, spec in (data.get(sec) or {}).items():
            if isinstance(spec, dict):
                if "sdk" in spec:
                    continue
                if "path" in spec or "git" in spec:
                    ctx.first_party.add(("Pub", name)) if "path" in spec else ctx.exclude("Pub", name, "", "non-registry source (git)", path)
                    continue
                spec = spec.get("version", "any")
            (ctx.dev_direct_names if dev else ctx.direct_names)["Pub"].add(name)
            if has_lock:
                continue
            exact = re.fullmatch(r"\d+\.\d+\.\d+\S*", str(spec).strip())
            ctx.add("Pub", name, exact.group(0) if exact else None, path, dev=dev, direct=True,
                    version_spec=None if exact else str(spec))


# ----------------------------------------------------------------------------- Swift
def swift_pkg_name(location: str) -> str:
    """Normalise a SwiftPM URL to OSV's SwiftURL form, e.g. github.com/vapor/vapor."""
    loc = location.strip()
    m = re.match(r"^[\w.-]+@([^:/]+):(.+)$", loc)  # git@github.com:owner/repo.git
    if m:
        loc = f"{m.group(1)}/{m.group(2)}"
    loc = re.sub(r"^[a-z+]+://", "", loc)
    loc = re.sub(r"^[^@/]+@", "", loc)
    return re.sub(r"\.git$", "", loc.rstrip("/"))


def parse_package_resolved(path, ctx: ParseContext):
    data = _json(path)
    pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
    for p in pins:
        loc = p.get("location") or p.get("repositoryURL") or ""
        state = p.get("state") or {}
        kind = p.get("kind", "remoteSourceControl")
        if kind in ("localSourceControl", "fileSystem") or not loc or loc.startswith(("/", ".", "file:")):
            ctx.first_party.add(("SwiftURL", p.get("identity") or p.get("package") or loc))
            continue
        name = swift_pkg_name(loc)
        if state.get("version"):
            ctx.add("SwiftURL", name, state["version"], path)
        else:
            ctx.exclude("SwiftURL", name, (state.get("branch") or state.get("revision") or "")[:12],
                        "pinned to a branch/commit, not a release", path)


def parse_package_swift(path, ctx: ParseContext, has_lock: bool):
    text = _read(path)
    m = re.search(r"""Package\s*\(\s*name:\s*"([^"]+)\"""", text)
    if m:
        ctx.first_party.add(("SwiftURL", m.group(1)))
    for dm in re.finditer(r"""\.package\s*\(([^)]*)\)""", text):
        args = dm.group(1)
        url = re.search(r"""url:\s*"([^"]+)\"""", args)
        if not url:
            if "path:" in args:
                continue
            continue
        name = swift_pkg_name(url.group(1))
        ctx.direct_names["SwiftURL"].add(name)
        if has_lock:
            continue
        exact = re.search(r"""exact:\s*"([^"]+)\"""", args) or re.search(r"""\.exact\s*\(\s*"([^"]+)\"""", args)
        rng = re.search(r"""(from|branch|revision|\.upToNextMajor|\.upToNextMinor)[^"]*"([^"]+)\"""", args)
        ctx.add("SwiftURL", name, exact.group(1) if exact else None, path, direct=True,
                version_spec=None if exact else (f"{rng.group(1)} {rng.group(2)}" if rng else "*"))


# ----------------------------------------------------------------------------- Elixir
_MIX_ENTRY = re.compile(r'^\s*"([\w]+)":\s*\{:(hex|git|path)\s*,\s*(.*)$')


def parse_mix_lock(path, ctx: ParseContext):
    by_name, pending = {}, []
    for line in _read(path).splitlines():
        m = _MIX_ENTRY.match(line)
        if not m:
            continue
        app, kind, rest = m.groups()
        if kind == "path":
            ctx.first_party.add(("Hex", app))
            continue
        if kind == "git":
            ctx.exclude("Hex", app, "", "non-registry source (git)", path)
            continue
        hm = re.match(r':(\w+)\s*,\s*"([^"]+)"', rest)
        if not hm:
            continue
        repo = re.search(r'\],\s*"([\w.-]+)"\s*,\s*"[0-9a-f]+"\s*\}', rest)
        if repo and repo.group(1) != "hexpm":
            ctx.exclude("Hex", hm.group(1), hm.group(2), f"private Hex repository ({repo.group(1)})", path)
            continue
        c = ctx.add("Hex", hm.group(1), hm.group(2), path)
        by_name[app] = c
        pending.append((c, re.findall(r"\{:(\w+),\s*\"[^\"]*\",\s*\[hex:", rest)))
    for c, deps in pending:
        for d in deps:
            if d in by_name:
                ctx.edge(c, by_name[d])


def parse_mix_exs(path, ctx: ParseContext, has_lock: bool):
    text = _read(path)
    m = re.search(r"\bapp:\s*:(\w+)", text)
    if m:
        ctx.first_party.add(("Hex", m.group(1)))
    # two single passes: one regex for the whole block takes minutes on a crafted file
    head = re.search(r"defp?\s+deps(?:\(\))?\s+do", text)
    tail = re.compile(r"\n[ \t\r]*end\b").search(text, head.end()) if head else None
    body = text[head.end():tail.start()] if tail else ""
    for dm in re.finditer(r"\{\s*:(\w+)\s*,((?:[^{}\[]|\[[^\[\]]*\]|\[(?![^\[\]]*\])){0,500})\}", body):
        name, rest = dm.group(1), dm.group(2)
        if re.search(r"\b(path|git|github|in_umbrella):", rest):
            if "in_umbrella" in rest or "path:" in rest:
                ctx.first_party.add(("Hex", name))
            else:
                ctx.exclude("Hex", name, "", "non-registry source (git)", path)
            continue
        dev = bool(re.search(r"only:\s*\[?\s*:(dev|test)\b(?!.*:prod)", rest))
        (ctx.dev_direct_names if dev else ctx.direct_names)["Hex"].add(name)
        if has_lock:
            continue
        ver = re.search(r'"([^"]+)"', rest)
        exact = re.fullmatch(r"(?:==\s*)?(\d+\.\d+\.\d+\S*)", ver.group(1).strip()) if ver else None
        ctx.add("Hex", name, exact.group(1) if exact else None, path, dev=dev, direct=True,
                version_spec=None if exact else (ver.group(1) if ver else "*"))


# ----------------------------------------------------------------------------- driver
def _walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        yield dirpath, set(filenames)


def discover(root: str, log=lambda m: None, build_tools: bool = False, repo_url: str | None = None,
             network: bool = True) -> ParseContext:
    ctx = ParseContext(root)
    ctx.repo_url, ctx.network = repo_url, network
    poms, csprojs, central = [], [], {}
    tree = list(_walk(root))

    def run(fn, path, *args):
        ctx.manifests.append(ctx.rel(path))
        try:
            fn(path, ctx, *args)
        except Exception as e:  # keep going on malformed files
            ctx.warnings.append(f"{ctx.rel(path)}: {type(e).__name__}: {e}")

    # Central package management for .NET must be known before reading .csproj files.
    for d, files in tree:
        if "Directory.Packages.props" in files:
            try:
                r = _strip_ns(ET.parse(os.path.join(d, "Directory.Packages.props")).getroot())  # nosec B314 - expat blocks entity expansion; no external entities
                for pv in r.iter("PackageVersion"):
                    if pv.get("Include") and pv.get("Version"):
                        central[pv.get("Include").lower()] = pv.get("Version")
            except ET.ParseError:
                pass

    for d, files in tree:
        j = lambda f: os.path.join(d, f)
        # npm
        npm_lock = next((f for f in ("package-lock.json", "npm-shrinkwrap.json") if f in files), None)
        if npm_lock:
            run(parse_package_lock, j(npm_lock))
        if "yarn.lock" in files:
            run(parse_yarn_lock, j("yarn.lock"))
        if "pnpm-lock.yaml" in files:
            run(parse_pnpm_lock, j("pnpm-lock.yaml"))
        if "bun.lock" in files:
            run(parse_bun_lock, j("bun.lock"))
        elif "bun.lockb" in files:
            ctx.warnings.append(f"{ctx.rel(j('bun.lockb'))}: binary Bun lockfile not readable; run `bun install --save-text-lockfile` to produce bun.lock")
        if "package.json" in files:
            has_lock = bool(npm_lock or {"yarn.lock", "pnpm-lock.yaml", "bun.lock"} & files)
            run(parse_package_json, j("package.json"), has_lock)
        # Python
        py_lock = False
        for lf, fn in (("poetry.lock", parse_poetry_lock), ("uv.lock", parse_uv_lock), ("Pipfile.lock", parse_pipfile_lock)):
            if lf in files:
                run(fn, j(lf))
                py_lock = True
        for f in sorted(files):
            if re.match(r"^requirements.*\.(txt|in)$", f) or (os.path.basename(d) == "requirements" and f.endswith(".txt")):
                if f.endswith(".in") and f[:-3] + ".txt" in files:
                    continue
                run(parse_requirements, j(f))
        if "pyproject.toml" in files:
            run(parse_pyproject, j("pyproject.toml"), py_lock)
        if "setup.cfg" in files:
            run(parse_setup_cfg, j("setup.cfg"))
        if "setup.py" in files:
            run(parse_setup_py, j("setup.py"))
        # Go / Rust / Ruby / PHP
        if "go.mod" in files:
            run(parse_go_mod, j("go.mod"))
        if "Cargo.lock" in files:
            run(parse_cargo_lock, j("Cargo.lock"))
        if "Cargo.toml" in files:
            run(parse_cargo_toml, j("Cargo.toml"))
        if "Gemfile.lock" in files or "gems.locked" in files:
            run(parse_gemfile_lock, j("Gemfile.lock" if "Gemfile.lock" in files else "gems.locked"))
        elif "Gemfile" in files or "gems.rb" in files:
            run(parse_gemfile, j("Gemfile" if "Gemfile" in files else "gems.rb"))
        # Dart / Swift / Elixir
        if "pubspec.lock" in files:
            run(parse_pubspec_lock, j("pubspec.lock"))
        if "pubspec.yaml" in files:
            run(parse_pubspec_yaml, j("pubspec.yaml"), "pubspec.lock" in files)
        if "Package.resolved" in files:
            run(parse_package_resolved, j("Package.resolved"))
        if "Package.swift" in files:
            run(parse_package_swift, j("Package.swift"), "Package.resolved" in files)
        if "mix.lock" in files:
            run(parse_mix_lock, j("mix.lock"))
        if "mix.exs" in files:
            run(parse_mix_exs, j("mix.exs"), "mix.lock" in files)
        if "composer.lock" in files:
            run(parse_composer_lock, j("composer.lock"))
        if "composer.json" in files:
            run(parse_composer_json, j("composer.json"))
        # Java
        if "pom.xml" in files:
            poms.append(j("pom.xml"))
        for f in files:
            if f in ("build.gradle", "build.gradle.kts"):
                run(parse_gradle, j(f))
            elif f == "gradle.lockfile" or (f.endswith(".lockfile") and "gradle" in d.replace("\\", "/")):
                run(parse_gradle_lockfile, j(f))
            elif f.endswith(".versions.toml"):
                run(parse_version_catalog, j(f))
            elif f.endswith((".csproj", ".fsproj", ".vbproj")):
                csprojs.append(j(f))
        # .NET
        if "packages.lock.json" in files:
            run(parse_nuget_lock, j("packages.lock.json"))
        if "packages.config" in files:
            run(parse_packages_config, j("packages.config"))
    if poms:
        ctx.manifests += [ctx.rel(p) for p in poms]
        try:
            parse_poms(poms, ctx)
        except Exception as e:
            ctx.warnings.append(f"pom.xml: {type(e).__name__}: {e}")
    for p in csprojs:
        run(parse_csproj, p, central)

    if build_tools:
        from .resolvers import resolve_with_build_tools
        resolve_with_build_tools(ctx, tree, log)
    from .artifacts import scan_artifacts
    scan_artifacts(ctx, log)
    _finalize(ctx)
    return ctx


def _finalize(ctx: ParseContext):
    comps = ctx.components
    # 1. Drop first-party components (own packages / sibling modules).
    own_names = {(e, ctx.norm(e, n)) for e, n in ctx.first_party}
    go_prefixes = ctx.first_party_prefixes["Go"]
    for key in list(comps):
        c = comps[key]
        own = (c.ecosystem, ctx.norm(c.ecosystem, c.name)) in own_names
        if c.ecosystem == "Go":
            own = own or any(c.name == p or c.name.startswith(p + "/") for p in go_prefixes)
        if own:
            ctx.excluded.append({"ecosystem": c.ecosystem, "name": c.name, "version": c.version or "",
                                 "reason": "first-party (this repository's own package/module)",
                                 "file": sorted(c.files)[0] if c.files else ""})
            del comps[key]
    # 2. A manifest entry without an exact version is redundant when a lockfile pinned the same package.
    pinned = {(c.ecosystem, ctx.norm(c.ecosystem, c.name)) for c in comps.values() if c.version}
    for key in list(comps):
        c = comps[key]
        if not c.version and (c.ecosystem, ctx.norm(c.ecosystem, c.name)) in pinned:
            del comps[key]
    for c in comps.values():
        c.deps = {d for d in c.deps if d in comps}
    # 3. Direct / dev flags from declared manifests.
    for c in comps.values():
        nn = ctx.norm(c.ecosystem, c.name)
        prod = {ctx.norm(c.ecosystem, n) for n in ctx.direct_names[c.ecosystem]}
        devn = {ctx.norm(c.ecosystem, n) for n in ctx.dev_direct_names[c.ecosystem]}
        if nn in prod or nn in devn:
            c.direct = True
            if c.dev is None:
                c.dev = nn not in prod
        elif c.direct is None and (prod or devn) and c.ecosystem in ctx.graph_ecosystems:
            c.direct = False
    # 4. Propagate dev-only status through the graph where the lockfile didn't say.
    for eco in ctx.graph_ecosystems:
        eco_comps = [c for c in comps.values() if c.ecosystem == eco]
        if not any(c.dev is None for c in eco_comps):
            continue
        def reached(roots):
            seen, stack = set(), list(roots)
            while stack:
                k = stack.pop()
                if k not in seen:
                    seen.add(k)
                    stack.extend(comps[k].deps)
            return seen

        prod = reached(c.key for c in eco_comps if c.direct and not c.dev)
        dev = reached(c.key for c in eco_comps if c.direct and c.dev)
        for c in eco_comps:
            if c.dev is None:
                # Development-only needs evidence: reached from a dev dependency and from no runtime one.
                # A package no root reaches (e.g. found inside a bundled JAR) is kept.
                c.dev = c.key in dev and c.key not in prod
    for c in comps.values():
        if c.dev is None:
            c.dev = False
