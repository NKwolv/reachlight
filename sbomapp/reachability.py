"""Static, source-level reachability analysis.

Three layers, from coarse to fine:
  1. Import reachability  - is the vulnerable package imported by first-party code?
  2. Graph reachability   - for transitive packages, is there a chain from an imported direct
                            dependency down to it (uses the lockfile dependency graph)?
  3. Symbol reachability  - does first-party code reference a vulnerable function/method named
                            by the advisory (OSV `ecosystem_specific` symbols, e.g. Go vuln DB),
                            or failing that, an API named in the advisory text?

This is heuristic: it does not build a full call graph, and dynamic imports/reflection can hide usage.
Each verdict carries a confidence and the evidence (file:line) it was based on.
"""
from __future__ import annotations

import os
import re
from functools import lru_cache

from .parsers import CPP_ECOSYSTEMS, SKIP_DIRS
from .util import pep503

ECO_EXT = {
    "npm": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"),
    "PyPI": (".py", ".pyw", ".ipynb"),
    "Go": (".go",),
    "crates.io": (".rs",),
    "RubyGems": (".rb", ".rake", ".ru", ".erb"),
    "Packagist": (".php",),
    "Maven": (".java", ".kt", ".kts", ".scala", ".groovy"),
    "NuGet": (".cs", ".fs", ".vb", ".cshtml", ".razor"),
    "Pub": (".dart",),
    "SwiftURL": (".swift",),
    "Hex": (".ex", ".exs", ".heex", ".eex"),
    "C/C++": (".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".ipp", ".inl", ".m", ".mm", ".cu"),
}
EXT_ECO = {ext: eco for eco, exts in ECO_EXT.items() for ext in exts}
MAX_FILES = 60000
MAX_BYTES = 1_500_000
NONPROD_RE = re.compile(
    r"(^|/)(tests?|__tests__|__mocks__|spec|specs|testing|e2e|fixtures?|examples?|samples?|docs?|benchmarks?|"
    r"testdata|scripts?)(/|$)|(^|/)test_[^/]*\.py$|_test\.(go|py)$|\.(test|spec|stories)\.[cm]?[jt]sx?$|"
    r"(Test|Tests|Spec)\.(java|kt|cs|scala|groovy)$|conftest\.py$", re.I)

# PyPI distribution name -> importable top-level module(s), for the common cases where they differ.
PY_IMPORT_MAP = {
    "beautifulsoup4": ["bs4"], "pyyaml": ["yaml"], "pillow": ["PIL"], "scikit-learn": ["sklearn"],
    "scikit-image": ["skimage"], "python-dateutil": ["dateutil"], "opencv-python": ["cv2"],
    "opencv-python-headless": ["cv2"], "opencv-contrib-python": ["cv2"], "protobuf": ["google.protobuf"],
    "attrs": ["attr", "attrs"], "pyjwt": ["jwt"], "python-jose": ["jose"], "pycryptodome": ["Crypto"],
    "pycryptodomex": ["Cryptodome"], "pyopenssl": ["OpenSSL"], "python-multipart": ["multipart"],
    "python-dotenv": ["dotenv"], "msgpack-python": ["msgpack"], "pymysql": ["pymysql"],
    "mysqlclient": ["MySQLdb"], "psycopg2-binary": ["psycopg2"], "psycopg-binary": ["psycopg"],
    "django-cors-headers": ["corsheaders"], "djangorestframework": ["rest_framework"],
    "django-filter": ["django_filters"], "google-cloud-storage": ["google.cloud.storage"],
    "google-api-python-client": ["googleapiclient"], "google-auth": ["google.auth", "google.oauth2"],
    "grpcio": ["grpc"], "pyzmq": ["zmq"], "pywin32": ["win32api", "win32con", "pywintypes"],
    "setuptools": ["setuptools", "pkg_resources"], "typing-extensions": ["typing_extensions"],
    "ruamel.yaml": ["ruamel.yaml"], "markdown": ["markdown"], "jinja2": ["jinja2"], "markupsafe": ["markupsafe"],
    "werkzeug": ["werkzeug"], "pyasn1-modules": ["pyasn1_modules"], "dnspython": ["dns"], "pysocks": ["socks"],
    "websocket-client": ["websocket"], "python-socketio": ["socketio"], "python-engineio": ["engineio"],
    "lxml-html-clean": ["lxml_html_clean"], "faiss-cpu": ["faiss"], "tensorflow-cpu": ["tensorflow"],
    "pymupdf": ["fitz", "pymupdf"], "python-magic": ["magic"], "python-ldap": ["ldap"], "pygithub": ["github"],
    "gitpython": ["git"], "python-gitlab": ["gitlab"], "msal-extensions": ["msal_extensions"],
    "azure-identity": ["azure.identity"], "azure-storage-blob": ["azure.storage.blob"], "boto3": ["boto3"],
    "pyjwkest": ["jwkest"], "itsdangerous": ["itsdangerous"], "pycparser": ["pycparser"], "cffi": ["cffi"],
    "langchain-community": ["langchain_community"], "langchain-core": ["langchain_core"],
}
PACKAGIST_NS = {"laravel/framework": ["illuminate"], "guzzlehttp/guzzle": ["guzzlehttp"],
                "phpmailer/phpmailer": ["phpmailer"], "twig/twig": ["twig"], "league/flysystem": ["league\\flysystem"]}
MAVEN_PKG = {"commons-io:commons-io": ["org.apache.commons.io"], "commons-lang:commons-lang": ["org.apache.commons.lang"],
             "com.google.guava:guava": ["com.google.common"], "commons-collections:commons-collections": ["org.apache.commons.collections"],
             "commons-codec:commons-codec": ["org.apache.commons.codec"], "commons-fileupload:commons-fileupload": ["org.apache.commons.fileupload"],
             "commons-beanutils:commons-beanutils": ["org.apache.commons.beanutils"], "junit:junit": ["org.junit", "junit"],
             "log4j:log4j": ["org.apache.log4j"], "com.h2database:h2": ["org.h2"], "mysql:mysql-connector-java": ["com.mysql"],
             "org.postgresql:postgresql": ["org.postgresql"]}
GENERIC_ARTIFACT_WORDS = {"core", "api", "common", "commons", "impl", "all", "parent", "bom", "lib", "java", "jdk8",
                          "jdk", "client", "starter"}

_IMPORT_PATTERNS = {
    "PyPI": [re.compile(r"^\s*import\s+([\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*)", re.M),
             re.compile(r"^\s*from\s+([\w.]+)\s+import\b", re.M),
             re.compile(r"""(?:importlib\.)?import_module\(\s*['"]([\w.]+)['"]""")],
    "npm": [re.compile(r"""\bfrom\s+['"]([^'"]+)['"]"""), re.compile(r"""\bimport\s+['"]([^'"]+)['"]"""),
            re.compile(r"""\brequire\(\s*['"]([^'"]+)['"]\s*\)"""), re.compile(r"""\bimport\(\s*['"]([^'"]+)['"]\s*\)"""),
            re.compile(r"""\brequire\.resolve\(\s*['"]([^'"]+)['"]""")],
    "Go": [re.compile(r"""^\s*import\s+(?:[\w.]+\s+)?"([^"]+)\"""", re.M)],
    "crates.io": [re.compile(r"\b(?:use|extern crate)\s+:?:?([a-zA-Z_][\w]*)"), re.compile(r"\b([a-z_][a-z0-9_]*)::")],
    "RubyGems": [re.compile(r"""^\s*require\s*\(?\s*['"]([^'"]+)['"]""", re.M)],
    "Packagist": [re.compile(r"^\s*use\s+(?:function\s+|const\s+)?\\?([A-Za-z_][\w\\]*)", re.M),
                  re.compile(r"\\?([A-Z][A-Za-z0-9_]*(?:\\[A-Za-z_][\w]*)+)::")],
    "Maven": [re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+)", re.M)],
    "NuGet": [re.compile(r"^\s*(?:global\s+)?using\s+(?:static\s+)?(?:\w+\s*=\s*)?([\w.]+)\s*;", re.M),
              re.compile(r"^\s*open\s+([\w.]+)", re.M), re.compile(r"^\s*@using\s+([\w.]+)", re.M)],
    "Pub": [re.compile(r"""^\s*(?:import|export)\s+['"]package:([\w]+)/""", re.M)],
    "SwiftURL": [re.compile(r"^\s*(?:@testable\s+|@_exported\s+|@preconcurrency\s+)?import\s+(?:(?:struct|class|enum|protocol|func|var|let|typealias)\s+)?([A-Za-z_]\w*)", re.M)],
    "C/C++": [re.compile(r'^\s*#\s*(?:include|import)\s*[<"]([^>"]+)[>"]', re.M)],
    "Hex": [re.compile(r"\b(?:alias|import|use|require)\s+([A-Z][\w]*(?:\.[A-Z][\w]*)*)"),
            re.compile(r"(?<![\w.:])([A-Z][\w]*(?:\.[A-Z][\w]*)*)\.[a-z_]\w*[!?]?\s*\(")],
}
_GO_BLOCK = re.compile(r"^\s*import\s*\((.*?)\)", re.M | re.S)
_RUST_SKIP = {"std", "core", "alloc", "crate", "self", "super", "Self"}


class SourceIndex:
    def __init__(self, root: str, exclude=()):
        self.root = root
        self.exclude = {e.strip("/") for e in exclude}
        self.files: dict[str, list[str]] = {e: [] for e in ECO_EXT}
        self.imports: dict[str, dict[str, set[str]]] = {e: {} for e in ECO_EXT}
        self.bundler_require = False
        self.truncated = False
        self._build()

    def _build(self):
        count = 0
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel_dir = os.path.relpath(dirpath, self.root).replace("\\", "/")
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")
                           and (d if rel_dir == "." else f"{rel_dir}/{d}") not in self.exclude]
            for f in filenames:
                eco = EXT_ECO.get(os.path.splitext(f)[1].lower())
                if not eco:
                    continue
                full = os.path.join(dirpath, f)
                try:
                    if os.path.getsize(full) > MAX_BYTES:
                        continue
                except OSError:
                    continue
                count += 1
                if count > MAX_FILES:
                    self.truncated = True
                    return
                rel = os.path.relpath(full, self.root).replace("\\", "/")
                self.files[eco].append(rel)
                text = self.read(rel)
                if eco == "RubyGems" and "Bundler.require" in text:
                    self.bundler_require = True
                for tok in self._extract(eco, text):
                    self.imports[eco].setdefault(tok, set()).add(rel)

    @lru_cache(maxsize=4096)
    def read(self, rel: str) -> str:
        try:
            with open(os.path.join(self.root, rel), "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    @staticmethod
    def _extract(eco: str, text: str):
        toks = set()
        for pat in _IMPORT_PATTERNS[eco]:
            for m in pat.finditer(text):
                val = m.group(1)
                if eco == "PyPI" and "," in val or (eco == "PyPI" and " as " in val):
                    for part in val.split(","):
                        toks.add(part.strip().split(" ")[0])
                else:
                    toks.add(val.strip())
        if eco == "Go":
            for block in _GO_BLOCK.finditer(text):
                for m in re.finditer(r'"([^"]+)"', block.group(1)):
                    toks.add(m.group(1))
        if eco == "npm":
            toks = {_npm_pkg(t) for t in toks if t and not t.startswith((".", "/", "node:", "~", "#", "@/"))}
        if eco == "PyPI":
            toks = {t for t in toks if t and not t.startswith(".")}
            toks |= {t.split(".")[0] for t in toks}
        if eco == "crates.io":
            toks = {t for t in toks if t not in _RUST_SKIP}
        if eco == "Packagist":
            toks = {t.lower().lstrip("\\") for t in toks}
        if eco == "C/C++":
            toks = {t.replace("\\", "/") for t in toks} | {t.replace("\\", "/").split("/")[-1] for t in toks}
        toks.discard("")
        return toks

    def has_sources(self, eco: str) -> bool:
        return bool(self.files.get(eco))


def _npm_pkg(spec: str) -> str:
    parts = spec.split("/")
    if spec.startswith("@") and len(parts) >= 2:
        return "/".join(parts[:2])
    return parts[0]


def python_import_names(name: str) -> list[str]:
    n = pep503(name)
    if n in PY_IMPORT_MAP:
        return PY_IMPORT_MAP[n]
    base = n.replace("-", "_").replace(".", "_")
    cands = [base]
    for prefix in ("python_", "py_", "django_"):
        if base.startswith(prefix) and len(base) > len(prefix) + 2:
            cands.append(base[len(prefix):])
    if "." in name:  # namespace packages such as zope.interface / ruamel.yaml
        cands.append(name.lower())
    return cands


def lang_of(c) -> str:
    return "C/C++" if c.ecosystem in CPP_ECOSYSTEMS else c.ecosystem


def files_importing(index: SourceIndex, c) -> set[str]:
    imps = index.imports.get(lang_of(c), {})
    eco, name = c.ecosystem, c.name
    hits: set[str] = set()
    if eco in CPP_ECOSYSTEMS:
        for h in c.extra.get("headers") or []:
            if h.endswith("/"):
                for tok, files in imps.items():
                    if tok.startswith(h) or ("/" + h) in tok:
                        hits |= files
            else:
                hits |= imps.get(h, set())
        return hits
    if eco == "npm":
        for cand in (name, name[len("@types/"):].replace("__", "/") if name.startswith("@types/") else None):
            if cand:
                hits |= imps.get(cand, set())
    elif eco == "PyPI":
        for mod in python_import_names(name):
            for tok, files in imps.items():
                if tok == mod or tok.startswith(mod + "."):
                    hits |= files
    elif eco == "Go":
        for tok, files in imps.items():
            if tok == name or tok.startswith(name + "/"):
                hits |= files
    elif eco == "crates.io":
        hits |= imps.get(name.replace("-", "_"), set())
    elif eco == "RubyGems":
        for tok, files in imps.items():
            if tok in (name, name.replace("-", "/")) or tok.startswith(name + "/"):
                hits |= files
    elif eco == "Packagist":
        vendor, _, pkg = name.lower().partition("/")
        squash = lambda s: re.sub(r"[-_.]", "", s)
        prefixes = PACKAGIST_NS.get(name.lower())
        for tok, files in imps.items():
            segs = [squash(s) for s in tok.split("\\")]
            if prefixes:
                ok = any(tok.startswith(p) for p in prefixes)
            else:
                ok = bool(segs) and (segs[0] == squash(vendor) or squash(vendor) in segs[0]) and (
                    squash(pkg) in segs or squash(pkg) in segs[0] or squash(pkg) == squash(vendor))
            if ok:
                hits |= files
    elif eco == "Maven":
        g, _, a = name.partition(":")
        mapped = MAVEN_PKG.get(name)
        distinct = [p for p in re.split(r"[-_.]", a.lower()) if p and p not in GENERIC_ARTIFACT_WORDS
                    and p not in g.lower().split(".")]
        g2 = ".".join(g.split(".")[:2])
        for tok, files in imps.items():
            if mapped:
                ok = any(tok == m or tok.startswith(m + ".") for m in mapped)
            elif distinct:
                segs = tok.lower().split(".")
                ok = tok.startswith(g2 + ".") and any(d in segs for d in distinct)
            else:
                ok = tok == g or tok.startswith(g + ".")
            if ok:
                hits |= files
    elif eco == "Pub":
        hits |= imps.get(name, set())
    elif eco == "SwiftURL":
        cands = swift_module_candidates(name)
        for tok, files in imps.items():
            t = tok.lower().lstrip("_")
            if any(t == c or (len(c) >= 3 and t.startswith(c)) for c in cands):
                hits |= files
    elif eco == "Hex":
        pref = hex_module_prefix(name)
        for tok, files in imps.items():
            t = tok.replace(".", "").lower()
            if t == pref or (t.startswith(pref) and len(pref) >= 3):
                hits |= files
    elif eco == "NuGet":
        low = name.lower()
        for tok, files in imps.items():
            t = tok.lower()
            if t == low or t.startswith(low + ".") or (t.count(".") >= 1 and low.startswith(t + ".")):
                hits |= files
    return hits


# Java/.NET advisories often name things that say nothing about whether the flaw is used.
TYPED_ECOS = {"Maven", "NuGet"}
GENERIC_METHODS = {"equals", "hashCode", "toString", "compareTo", "getClass", "valueOf", "get", "set", "add", "put", "of",
                   "run", "apply", "close", "read", "write", "parse", "build", "create", "clone", "init"}
PLATFORM_PREFIXES = ("java.", "javax.", "jakarta.", "System.", "Microsoft.Win32.")
_IMPORT_LINE = re.compile(r"^(import|using|package|namespace)\s")


def _too_vague(sym: str) -> bool:
    """True when a JVM/.NET symbol can't identify use of the vulnerable library code."""
    name = sym.replace("()", "")
    parts = [p for p in re.split(r"\.|#|::", name) if p]
    if name.startswith(PLATFORM_PREFIXES):      # a JDK/BCL class is not the library's own code
        return True
    if parts[-1] in GENERIC_METHODS:
        return True
    return len(parts) > 1 and all(p[:1].islower() for p in parts)  # a package name, not a class or method


def _symbol_regex(sym: str, eco: str):
    parts = [p for p in re.split(r"\.|#|::", sym.replace("()", "")) if p]
    if not parts or (eco in TYPED_ECOS and _too_vague(sym)):
        return None
    last = re.escape(parts[-1])
    if eco == "Go":
        # Go: unexported symbols are internal entry points; match only exported names.
        if not parts[-1][:1].isupper():
            return None
        return re.compile(rf"\.{last}\s*[\(\[{{]|\b{last}\s*\(")
    distinctive = len(parts[-1]) >= 8  # short names like add/get/load are too common to match unqualified
    if len(parts) >= 2:
        alts = [rf"\b{re.escape(parts[-2])}\s*(\.|::|->|#)\s*{last}\s*\(", rf"\bimport\b[^\n;]*\b{last}\b"]
        if distinctive:
            alts.append(rf"\.{last}\s*\(")
        return re.compile("|".join(f"({a})" for a in alts))
    return re.compile(rf"\b{last}\s*\(") if distinctive or eco != "npm" else re.compile(rf"\.{last}\s*\(")


def find_symbol_uses(index: SourceIndex, files, symbols, eco, go_paths=None, limit=6):
    evidence = []
    for s in symbols:
        rx = _symbol_regex(s["symbol"], eco)
        if rx is None:
            continue
        target_files = files
        if eco == "Go" and s.get("path"):
            target_files = [f for f in files if s["path"] in index.imports["Go"] and f in index.imports["Go"][s["path"]]]
        for rel in sorted(target_files):
            text = index.read(rel)
            for m in rx.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                line = text.splitlines()[line_no - 1].strip() if text else ""
                if line.startswith(("//", "#", "*", "/*")):
                    continue
                if eco in TYPED_ECOS and _IMPORT_LINE.match(line):  # importing a type is not calling it
                    continue
                evidence.append({"file": rel, "line": line_no, "code": line[:200], "symbol": s["symbol"],
                                 "source": s["source"]})
                break
            if len(evidence) >= limit:
                return evidence
    return evidence


def _evidence_lines(index, files, c, limit=4):
    """First import statement per file, for display."""
    out = []
    probe = c.name.split(":")[-1].split("/")[-1].replace("-", "_").lower()
    for rel in sorted(files)[:limit]:
        text = index.read(rel)
        line_no, code = 1, ""
        for i, line in enumerate(text.splitlines(), 1):
            low = line.lower().replace("-", "_")
            if ("import" in low or "require" in low or "using" in low or "use " in low or "include" in low) and probe[:6] in low:
                line_no, code = i, line.strip()
                break
        out.append({"file": rel, "line": line_no, "code": code[:200]})
    return out


WEAK_MAPPING = {"Packagist", "Maven", "NuGet", "RubyGems", "SwiftURL", "Hex", "Binary"}
SWIFT_MODULES = {"apple/swift-nio": ["nio"], "apple/swift-crypto": ["crypto", "_cryptoextras"],
                 "apple/swift-log": ["logging"], "apple/swift-metrics": ["metrics", "coremetrics"],
                 "apple/swift-protobuf": ["swiftprotobuf"], "grpc/grpc-swift": ["grpc"],
                 "swift-server/async-http-client": ["asynchttpclient"], "vapor/vapor": ["vapor", "xctvapor"],
                 "realm/realm-swift": ["realm", "realmswift"], "firebase/firebase-ios-sdk": ["firebase"]}


def swift_module_candidates(name: str) -> list[str]:
    tail = "/".join(name.split("/")[-2:]).lower()
    if tail in SWIFT_MODULES:
        return SWIFT_MODULES[tail]
    repo = name.split("/")[-1].lower()
    base = re.sub(r"^swift-|-swift$|-ios$|\.swift$", "", repo)
    return list(dict.fromkeys([re.sub(r"[-_.]", "", base), re.sub(r"[-_.]", "", repo)]))


def hex_module_prefix(name: str) -> str:
    return "".join(w.capitalize() for w in name.split("_")).lower()


def analyze(index: SourceIndex, components: dict, findings_by_comp: dict):
    """Annotate components and findings in place with reachability verdicts."""
    comp_info = {}
    for key, c in components.items():
        files = files_importing(index, c)
        prod = {f for f in files if not NONPROD_RE.search(f)}
        comp_info[key] = {"files": files, "prod": prod}

    # Graph: walk from imported direct deps through the lockfile dependency graph.
    via: dict[str, list[str]] = {}
    roots = [k for k, c in components.items() if comp_info[k]["prod"]]
    for r in roots:
        via.setdefault(r, [r])
    queue = list(roots)
    while queue:
        k = queue.pop(0)
        for d in sorted(components[k].deps):
            if d not in via:
                via[d] = via[k] + [d]
                queue.append(d)

    graph_ecos = _graph_ecos(components)
    for key, c in components.items():
        info = comp_info[key]
        eco = c.ecosystem
        weak = eco in WEAK_MAPPING or bool(c.extra.get("headers_guessed"))
        lang = lang_of(c)
        if c.extra.get("os_package"):
            state = {"state": "unknown", "confidence": "low", "test_only": False, "evidence": [], "via": None,
                     "reason": "OS package installed in the container image; whether the application uses it isn't analysed"}
        elif eco in CPP_ECOSYSTEMS and not c.extra.get("headers"):
            state = {"state": "unknown", "confidence": "low", "test_only": False, "evidence": [], "via": None,
                     "reason": "Binary or source dependency without known headers; usage can't be traced"}
        elif eco == "RubyGems" and c.direct and index.bundler_require and not info["files"]:
            state = {"state": "imported", "confidence": "medium", "test_only": False,
                     "reason": "Direct gem auto-required by Bundler.require", "evidence": [], "via": None}
        elif not index.has_sources(lang):
            state = {"state": "unknown", "confidence": "low", "test_only": False, "evidence": [], "via": None,
                     "reason": f"No {lang} source files found to analyse"}
        elif info["prod"]:
            state = {"state": "imported", "confidence": "high" if not weak else "medium", "test_only": False,
                     "reason": f"Imported by {len(info['prod'])} first-party file(s)",
                     "evidence": _evidence_lines(index, info["prod"], c), "via": None}
        elif key in via:
            chain = [components[k].name for k in via[key]]
            state = {"state": "transitive", "confidence": "medium", "test_only": False, "evidence": [],
                     "via": chain, "reason": "Pulled in by an imported dependency: " + " → ".join(chain)}
        elif info["files"]:
            state = {"state": "imported", "confidence": "medium", "test_only": True,
                     "reason": "Imported only from test/example/script code",
                     "evidence": _evidence_lines(index, info["files"], c), "via": None}
        elif c.direct is not True and eco not in graph_ecos:
            state = {"state": "transitive", "confidence": "low", "test_only": False, "evidence": [], "via": None,
                     "reason": "Transitive dependency; no dependency graph available to trace its parent"}
        else:
            state = {"state": "not_imported", "confidence": "low" if weak else "medium", "test_only": False,
                     "evidence": [], "via": None,
                     "reason": ("No import of this package found in first-party code"
                                + (" (import-name mapping for this ecosystem is heuristic)" if weak else "")
                                + ("; it may still be used via CLI, config or plugins" if eco == "npm" else ""))}
        c.reachability = state

        for f in findings_by_comp.get(key, []):
            r = dict(state)
            syms = f.get("symbols") or []
            files = info["prod"] or info["files"]
            if state["state"] == "imported" and syms and files:
                structured = [s for s in syms if s["source"] == "osv"]
                use = find_symbol_uses(index, files, structured or syms, eco)
                if use:
                    r = {**state, "state": "reachable", "confidence": "high" if structured else "medium",
                         "evidence": use,
                         "reason": f"Vulnerable symbol {use[0]['symbol']} is referenced at {use[0]['file']}:{use[0]['line']}"}
                elif structured and any(_symbol_regex(s["symbol"], eco) for s in structured):
                    r = {**state, "state": "not_reachable", "confidence": "medium",
                         "reason": f"Package is imported but none of the {len(structured)} vulnerable symbol(s) listed by "
                                   f"the advisory are referenced"}
                else:
                    r["reason"] += "; advisory names no symbols we could match, so the vulnerable code path is unconfirmed"
            f["reachability"] = r


def _graph_ecos(components):
    return {c.ecosystem for c in components.values() if c.deps}
