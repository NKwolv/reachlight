"""Binary artefacts and C/C++ dependencies.

Binaries committed to the repository
  .jar/.war/.ear/.aar  META-INF/maven/**/pom.properties (exact), else SHA-1 lookup on Maven Central, else MANIFEST.MF/filename.
                       Shaded (embedded) libraries and nested jars (WEB-INF/lib, BOOT-INF/lib) are listed too.
  .nupkg               the .nuspec inside (exact id, version, licence)
  .dll/.exe (.NET)     assembly version resource -> NuGet package id/version, checked against nuget.org
  native .dll/.exe/.so/.dylib/.a/.lib
                       version-resource strings, file name and embedded version banners of well-known libraries
C/C++
  git submodules       .gitmodules + the pinned commit (exact; OSV commit query)
  CMake                FetchContent_Declare / ExternalProject_Add / CPMAddPackage (repo + tag/commit)
  Conan                conan.lock, conanfile.txt, conanfile.py
  vcpkg                vcpkg.json (+ overrides, + builtin baseline resolved from microsoft/vcpkg)
  vendored source      third_party/, vendor/, external/, deps/... matched by file hashes against OSV's index
                       of upstream releases, with version-header detection of well-known libraries as fallback.
"""
from __future__ import annotations

import base64
import configparser
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlparse

from . import knownlibs as K
from .util import HttpError, cache_get, cache_put, http_json, version_key

WALK_SKIP = {".git", "node_modules", ".venv", "venv", "env", ".tox", "__pycache__", ".gradle", ".idea", ".vscode",
             ".mypy_cache", ".pytest_cache", "site-packages"}
JAR_EXT = (".jar", ".war", ".ear", ".aar")
PE_EXT = (".dll", ".exe")
NATIVE_EXT = (".so", ".dylib", ".a", ".lib")
CPP_EXT = (".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".ipp", ".inl")
VENDOR_DIRS = {"3rdparty", "third_party", "third-party", "thirdparty", "vendor", "vendored", "external", "externals",
               "extern", "deps", "dep", "libs", "contrib", "ext", "submodules"}
MAX_BINARY = 64 * 1024 * 1024
MAX_HASH_FILES = 10000


def _set(c, **kw):
    c.extra.update({k: v for k, v in kw.items() if v not in (None, "", [], {})})
    return c


def _hashes(data: bytes) -> dict:
    return {"SHA-1": hashlib.sha1(data, usedforsecurity=False).hexdigest(), "SHA-256": hashlib.sha256(data).hexdigest()}


def _walk(root, skip_rel=()):
    for d, dirs, files in os.walk(root):
        rel_d = os.path.relpath(d, root).replace("\\", "/")
        dirs[:] = [x for x in dirs if x not in WALK_SKIP and not x.startswith(".")
                   and (x if rel_d == "." else f"{rel_d}/{x}") not in skip_rel]
        for f in files:
            full = os.path.join(d, f)
            yield os.path.relpath(full, root).replace("\\", "/"), full


def _git_env():
    env = os.environ.copy()
    env.update({"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})
    return env


# ============================================================================ network helpers
def maven_by_sha1(sha1: str):
    hit = cache_get("mvnsha1", sha1, 30 * 86400)
    if hit is not None:
        return tuple(hit["gav"]) if hit.get("gav") else None
    try:
        d = http_json(f"https://search.maven.org/solrsearch/select?q=1:%22{sha1}%22&rows=1&wt=json", retries=2, timeout=20)
    except HttpError:
        return None
    docs = ((d or {}).get("response") or {}).get("docs") or []
    gav = (docs[0]["g"], docs[0]["a"], docs[0]["v"]) if docs else None
    cache_put("mvnsha1", sha1, {"gav": list(gav) if gav else None})
    return gav


def nuget_versions(pkg_id: str):
    key = pkg_id.lower()
    hit = cache_get("nugetver", key, 86400)
    if hit is not None:
        return hit.get("versions")
    try:
        d = http_json(f"https://api.nuget.org/v3-flatcontainer/{quote(key, safe='')}/index.json", retries=2, timeout=20)
    except HttpError:
        return None
    versions = (d or {}).get("versions")
    cache_put("nugetver", key, {"versions": versions})
    return versions


_LS_REMOTE: dict = {}


def ls_remote_tags(repo_url: str) -> dict:
    """tag -> commit sha (peeled), cached."""
    if repo_url in _LS_REMOTE:
        return _LS_REMOTE[repo_url]
    hit = cache_get("lsremote", repo_url, 86400)
    if hit is None:
        tags = {}
        try:
            proc = subprocess.run(["git", "ls-remote", "--tags", repo_url], capture_output=True, text=True, timeout=90,
                                  env=_git_env())
            for line in proc.stdout.splitlines():
                sha, _, ref = line.partition("\t")
                if not ref.startswith("refs/tags/"):
                    continue
                tag = ref[len("refs/tags/"):]
                if tag.endswith("^{}"):
                    tags[tag[:-3]] = sha  # peeled (annotated tag -> commit) wins
                else:
                    tags.setdefault(tag, sha)
        except (subprocess.TimeoutExpired, OSError):
            pass
        hit = tags
        cache_put("lsremote", repo_url, hit)
    _LS_REMOTE[repo_url] = hit
    return hit


def tag_to_version(tag: str, repo_name: str = "") -> str:
    t = tag
    for pre in (repo_name + "-", repo_name + "_", "release-", "version-", "rel-", "ver-", "v", "V", "R_", "VER-", "cares-", "curl-",
                "openssl-", "OpenSSL_", "boost-", "libssh2-", "pcre2-", "bzip2-"):
        if pre and t.startswith(pre) and len(t) > len(pre) and t[len(pre)].isdigit():
            t = t[len(pre):]
            break
    if re.fullmatch(r"\d+(_\d+)+[a-z]?", t):
        t = t.replace("_", ".")
    if re.fullmatch(r"\d+(-\d+)+", t):
        t = t.replace("-", ".")
    return re.sub(r"-stable$", "", t)


def determine_version(name: str, hashes: list) -> dict | None:
    key = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    hit = cache_get("detver", key, 7 * 86400)
    if hit is not None:
        return hit.get("match")
    try:
        d = http_json("https://api.osv.dev/v1experimental/determineversion", {"name": name, "file_hashes": hashes},
                      timeout=90, retries=2)
    except HttpError:
        return None
    matches = sorted((d or {}).get("matches") or [], key=lambda m: -m.get("score", 0))
    best = matches[0] if matches else None
    cache_put("detver", key, {"match": best})
    return best


def normalize_repo(url: str, base_repo: str | None = None) -> str | None:
    u = url.strip()
    if u.startswith(("../", "./")) and base_repo:
        parts = base_repo.rstrip("/").split("/")
        for seg in u.split("/"):
            if seg == "..":
                parts = parts[:-1]
            elif seg not in (".", ""):
                parts.append(seg)
        u = "/".join(parts)
    m = re.match(r"^[\w.-]+@([^:/]+):(.+)$", u)
    if m:
        u = f"https://{m.group(1)}/{m.group(2)}"
    if u.startswith("gh:"):
        u = "https://github.com/" + u[3:]
    p = urlparse(u if "://" in u else "https://" + u)
    if not p.hostname:
        return None
    path = re.sub(r"\.git$", "", p.path.rstrip("/"))
    return f"{p.hostname.lower()}{path}"


# ============================================================================ JAR / WAR / NUPKG
def _props(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def _manifest(text: str) -> dict:
    out, last = {}, None
    for line in text.splitlines():
        if line.startswith(" ") and last:
            out[last] += line[1:]
        elif ":" in line:
            last, _, v = line.partition(":")
            out[last.strip()] = v.strip()
    return out


def scan_jar(ctx, data: bytes, label: str, depth: int, log, parent=None):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        ctx.exclude("Binary", label.split("/")[-1], "", "unreadable archive", label)
        return
    hashes = _hashes(data)
    names = zf.namelist()
    stem = re.sub(r"\.(jar|war|ear|aar)$", "", label.split("/")[-1].split("!/")[-1], flags=re.I)
    gavs = []
    for n in names:
        if re.fullmatch(r"META-INF/maven/[^/]+/[^/]+/pom\.properties", n):
            p = _props(zf.read(n).decode("utf-8", "replace"))
            if p.get("groupId") and p.get("artifactId") and p.get("version"):
                gavs.append((p["groupId"], p["artifactId"], p["version"]))
    primary = None
    if gavs:
        primary = next((g for g in gavs if stem == f"{g[1]}-{g[2]}" or stem == g[1]), None)
        if primary is None and len(gavs) == 1:
            primary = gavs[0]
    me = None
    if primary:
        me = ctx.add("Maven", f"{primary[0]}:{primary[1]}", primary[2], label, direct=parent is None)
        _set(me, technique="manifest-analysis", confidence=1.0, detection="pom.properties inside archive",
             hashes=hashes, location=label)
    else:
        gav = maven_by_sha1(hashes["SHA-1"]) if ctx.network else None
        if gav:
            me = ctx.add("Maven", f"{gav[0]}:{gav[1]}", gav[2], label, direct=parent is None)
            _set(me, technique="hash-comparison", confidence=1.0, detection="SHA-1 matched on Maven Central",
                 hashes=hashes, location=label)
        else:
            mf = {}
            if "META-INF/MANIFEST.MF" in names:
                mf = _manifest(zf.read("META-INF/MANIFEST.MF").decode("utf-8", "replace"))
            name = mf.get("Bundle-SymbolicName", "").split(";")[0] or mf.get("Implementation-Title") or mf.get("Automatic-Module-Name")
            ver = mf.get("Bundle-Version") or mf.get("Implementation-Version")
            if not (name and ver):
                fm = re.match(r"^(.+?)-(\d+(?:\.\d+)+[\w.\-]*)$", stem)
                name, ver, how, conf = (fm.group(1), fm.group(2), "file name", 0.3) if fm else (None, None, None, 0)
            else:
                how, conf = "MANIFEST.MF", 0.5
            if name and ver and not gavs:
                me = ctx.add("Binary", name, ver, label, direct=parent is None)
                _set(me, technique="manifest-analysis" if how == "MANIFEST.MF" else "filename", confidence=conf,
                     detection=f"{how} (no Maven coordinates)", hashes=hashes, location=label, cpe_keyword=name.split(".")[-1])
            elif not gavs:
                ctx.exclude("Binary", stem, "", "Java archive not identified (no pom.properties, unknown to Maven Central)", label)
    if parent is not None and me is not None:
        ctx.edge(parent, me)
    for g in gavs:  # shaded / embedded libraries
        if g == primary:
            continue
        emb = ctx.add("Maven", f"{g[0]}:{g[1]}", g[2], label, direct=False)
        _set(emb, technique="manifest-analysis", confidence=0.9, detection="shaded into another archive",
             embedded_in=label, location=label)
        if me is not None:
            ctx.edge(me, emb)
    if depth < 2:
        for n in names:
            if n.lower().endswith(".jar") and not n.endswith("/"):
                info = zf.getinfo(n)
                if info.file_size <= MAX_BINARY:
                    scan_jar(ctx, zf.read(n), f"{label}!/{n}", depth + 1, log, parent=me)


def scan_nupkg(ctx, data: bytes, label: str):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        spec = next(n for n in zf.namelist() if n.endswith(".nuspec") and "/" not in n)
        root = ET.fromstring(zf.read(spec))  # nosec B314 - expat blocks entity expansion; no external entities
    except (zipfile.BadZipFile, StopIteration, ET.ParseError):
        ctx.exclude("NuGet", label.split("/")[-1], "", "unreadable .nupkg", label)
        return
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    md = root.find("metadata")
    pid, ver = md.findtext("id"), md.findtext("version")
    lic_el = md.find("license")
    lic = lic_el.text.strip() if lic_el is not None and lic_el.get("type") == "expression" and lic_el.text else None
    c = ctx.add("NuGet", pid, ver, label, direct=True, license=lic)
    _set(c, technique="manifest-analysis", confidence=1.0, detection=".nuspec inside package", hashes=_hashes(data), location=label)


# ============================================================================ PE / ELF / Mach-O
_VS_KEYS = ("ProductName", "ProductVersion", "FileVersion", "CompanyName", "OriginalFilename", "InternalName",
            "FileDescription", "LegalCopyright")


def pe_info(data: bytes) -> dict | None:
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        dd = opt + (96 if magic == 0x10B else 112)
        clr = struct.unpack_from("<I", data, dd + 8 * 14)[0] if len(data) > dd + 8 * 15 else 0
    except struct.error:
        return None
    info = {"managed": clr != 0}
    anchor = data.find("StringFileInfo".encode("utf-16-le"))
    start = anchor if anchor >= 0 else 0
    for key in _VS_KEYS:
        k = key.encode("utf-16-le") + b"\0\0"
        i = data.find(k, start)
        if i < 0:
            continue
        j = i + len(k)
        if (j - i) % 2:
            continue
        while j < len(data) - 1 and data[j:j + 2] == b"\0\0":
            j += 2
        end = j
        while end < len(data) - 1 and data[end:end + 2] != b"\0\0" and end - j < 400:
            end += 2
        val = data[j:end].decode("utf-16-le", "replace").strip()
        if val and val.isprintable() and len(val) < 200:
            info[key] = val
    return info


def _clean_ver(v: str | None) -> str | None:
    if not v:
        return None
    v = v.split("+")[0].strip().replace(",", ".").replace(" ", "")
    m = re.match(r"^\d+(\.\d+)*[a-z]?(-[\w.]+)?", v)
    return m.group(0) if m else None


def scan_native_or_dotnet(ctx, data: bytes, label: str, ext: str):
    fname = label.split("/")[-1]
    stem = re.sub(r"(\.so(\.\d+)*|\.dll|\.exe|\.dylib|\.a|\.lib)$", "", fname, flags=re.I)
    hashes = _hashes(data)
    info = pe_info(data) if ext in PE_EXT else None

    if info and info.get("managed"):
        ids = []
        for cand in (info.get("OriginalFilename"), info.get("InternalName"), fname):
            if cand:
                s = re.sub(r"\.(dll|exe)$", "", cand, flags=re.I)
                if s and s not in ids:
                    ids.append(s)
        pv, fv = _clean_ver(info.get("ProductVersion")), _clean_ver(info.get("FileVersion"))
        cands = [x for x in dict.fromkeys([pv, pv and re.sub(r"\.0$", "", pv), fv and ".".join(fv.split(".")[:3]), fv]) if x]
        for pid in ids:
            versions = nuget_versions(pid) if ctx.network else None
            if versions:
                lv = {v.lower(): v for v in versions}
                ver = next((lv[c.lower()] for c in cands if c.lower() in lv), None)
                c = ctx.add("NuGet", pid, ver, label, direct=True, version_spec=None if ver else f"assembly {fv or pv}")
                _set(c, technique="binary-analysis", confidence=0.8 if ver else 0.5, hashes=hashes, location=label,
                     detection=f".NET assembly matched to NuGet package{'' if ver else ' (version not confirmed)'}")
                return
        if not ctx.network and ids:
            c = ctx.add("NuGet", ids[0], pv or fv, label, direct=True)
            _set(c, technique="binary-analysis", confidence=0.4, hashes=hashes, location=label,
                 detection=".NET assembly (not verified against nuget.org)")
            return
        # managed but not a NuGet package: fall through to generic handling

    company = (info or {}).get("CompanyName", "")
    product = (info or {}).get("ProductName", "")
    if "microsoft" in company.lower() and not (info or {}).get("managed") and re.search(r"windows|visual|runtime|\.net", product, re.I):
        ctx.exclude("Binary", fname, (info or {}).get("ProductVersion", ""), "Microsoft OS/runtime binary (not OSS)", label)
        return

    banners = K.banner_scan(data)
    key = K.lookup_name(stem) or (info and K.lookup_name(re.sub(r"\.(dll|exe)$", "", info.get("OriginalFilename", ""), flags=re.I)))
    added = []
    for bkey, bver in banners:
        c = ctx.add("Binary", bkey, bver, label, direct=True, license=K.license_for(bkey, bver))
        _set(c, technique="binary-analysis", confidence=0.8, hashes=hashes if bkey == key else None, location=label,
             detection="version string of a known library found in binary", known=bkey, cpe=list(K.KNOWN[bkey]["cpe"]),
             headers=K.headers_for(bkey), embedded_in=None if bkey == key else label)
        added.append(bkey)
    if key and key not in added:
        ver = _clean_ver((info or {}).get("ProductVersion")) or _clean_ver((info or {}).get("FileVersion"))
        if ver and re.fullmatch(r"\d+\.\d+\.\d+\.0", ver):
            ver = ver[:-2]  # Windows 4-part file versions: 3.50.4.0 -> 3.50.4
        if not ver:
            m = re.search(r"\.so\.(\d+(?:\.\d+)+)$|[-_.](\d+(?:\.\d+)+)\.(?:dylib|dll)$", fname)
            ver = (m.group(1) or m.group(2)) if m else None
        c = ctx.add("Binary", key, ver, label, direct=True, license=K.license_for(key, ver),
                    version_spec=None if ver else "unknown")
        _set(c, technique="binary-analysis" if info else "filename", confidence=0.6 if ver else 0.3, hashes=hashes,
             location=label, detection="known library identified by file name" + (" and version resource" if info else ""),
             known=key, cpe=list(K.KNOWN[key]["cpe"]), headers=K.headers_for(key))
        added.append(key)
    if added:
        return
    pv = _clean_ver((info or {}).get("ProductVersion")) or _clean_ver((info or {}).get("FileVersion"))
    name = product or (info or {}).get("FileDescription")
    if not (name and pv):
        m = re.match(r"^(?:lib)?([A-Za-z][\w+-]*?)[-_.]?(\d+(?:\.\d+)+)$", stem) or re.search(r"^(?:lib)?([A-Za-z][\w+-]*)\.so\.(\d+(?:\.\d+)+)$", fname)
        name, pv = (m.group(1), m.group(2)) if m else (None, None)
        how, conf = "file name", 0.2
    else:
        how, conf = "version resource", 0.3
    if name and pv:
        c = ctx.add("Binary", name, pv, label, direct=True)
        _set(c, technique="filename" if how == "file name" else "binary-analysis", confidence=conf, hashes=hashes, location=label,
             detection=f"unrecognised binary, identified from {how}", cpe_keyword=re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_"),
             vendor=company or None)
    else:
        ctx.exclude("Binary", fname, "", "binary not identified (no version information)", label)


def scan_binaries(ctx, files, log):
    counts = {"archives": 0, "binaries": 0}
    for rel, full in files:
        low = rel.lower()
        ext = os.path.splitext(low)[1]
        is_so = re.search(r"\.so(\.\d+)*$", low) is not None
        if not (ext in JAR_EXT or ext == ".nupkg" or ext in PE_EXT or ext in NATIVE_EXT or is_so):
            continue
        try:
            if os.path.getsize(full) > MAX_BINARY:
                ctx.warnings.append(f"{rel}: binary over {MAX_BINARY // 2**20} MB not analysed")
                continue
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        try:
            if ext in JAR_EXT:
                counts["archives"] += 1
                scan_jar(ctx, data, rel, 0, log)
            elif ext == ".nupkg":
                counts["archives"] += 1
                scan_nupkg(ctx, data, rel)
            else:
                counts["binaries"] += 1
                scan_native_or_dotnet(ctx, data, rel, ".so" if is_so else ext)
        except Exception as e:  # one bad file must not stop the scan
            ctx.warnings.append(f"{rel}: {type(e).__name__}: {e}")
        ctx.manifests.append(f"{rel} [binary]")
    if any(counts.values()):
        log(f"Binaries: {counts['archives']} archive(s), {counts['binaries']} native/.NET file(s) analysed")


# ============================================================================ C/C++: git submodules, CMake, Conan, vcpkg
def _add_git_dep(ctx, repo_url, ref, path, how, direct=True, technique="manifest-analysis"):
    """Dependency pinned to a git repo + ref (tag or commit). Resolves tags to commits via ls-remote."""
    repo = normalize_repo(repo_url, ctx.repo_url)
    if not repo:
        return None
    own = normalize_repo(ctx.repo_url) if ctx.repo_url else None
    if own and repo.lower() == own.lower():
        ctx.exclude("Git", repo, ref or "", "first-party (the scanned repository itself)", path)
        return None
    same_org = bool(own and repo.lower().split("/")[:2] == own.lower().split("/")[:2])
    ref = (ref or "").strip().strip('"')
    commit = ref if re.fullmatch(r"[0-9a-f]{40}", ref) else None
    tag = None if commit else (ref or None)
    version = tag_to_version(tag, repo.split("/")[-1]) if tag else None
    if ctx.network and (commit or tag):
        tags = ls_remote_tags("https://" + repo)
        if tag and not commit:
            commit = tags.get(tag)
        if commit and not version:
            t = next((t for t, s in tags.items() if s == commit), None)
            if t:
                tag, version = t, tag_to_version(t, repo.split("/")[-1])
    version = version or (commit[:12] if commit else None)
    key = K.lookup_repo(repo)
    name_part = repo.split("/")[-1].lower()
    headers = K.headers_for(key) if key else [f"{name_part}.h", f"{name_part}.hpp", f"{name_part}/"]
    c = ctx.add("Git", repo, version, path, direct=direct, license=K.license_for(key, version) if key else None,
                version_spec=None if version else (ref or "default branch"))
    _set(c, technique=technique, confidence=1.0 if commit else 0.7, detection=how, repo="https://" + repo, commit=commit,
         same_org=same_org or None,
         osv_commit=commit, tag=tag, known=key, cpe=list(K.KNOWN[key]["cpe"]) if key else None, headers=headers,
         headers_guessed=None if key else True)
    return c


def scan_submodules(ctx, log):
    gm = os.path.join(ctx.root, ".gitmodules")
    if not os.path.exists(gm):
        return
    text = open(gm, encoding="utf-8", errors="replace").read()
    subs = {}
    for m in re.finditer(r'\[submodule\s+"([^"]+)"\]((?:\n(?!\[).*)*)', text):
        body = m.group(2)
        p = re.search(r"^\s*path\s*=\s*(.+)$", body, re.M)
        u = re.search(r"^\s*url\s*=\s*(.+)$", body, re.M)
        if p and u:
            subs[p.group(1).strip()] = u.group(1).strip()
    links = {}
    for ref in ("FETCH_HEAD", "HEAD"):
        proc = subprocess.run(["git", "ls-tree", "-r", "-z", "--full-tree", ref], cwd=ctx.root, capture_output=True,
                              timeout=120, env=_git_env())
        if proc.returncode == 0:
            for entry in proc.stdout.split(b"\0"):
                meta, _, path = entry.partition(b"\t")
                if meta.startswith(b"160000 commit "):
                    links[path.decode("utf-8", "replace")] = meta.split()[2].decode()
            break
    ctx.manifests.append(".gitmodules")
    for path, url in subs.items():
        ctx.exclude_paths.add(path.strip("/"))
        _add_git_dep(ctx, url, links.get(path), gm, f"git submodule at {path}")
    if subs:
        log(f"Git submodules: {len(subs)}")


def _cmake_vars(text):
    out = {}
    for m in re.finditer(r'\bset\s*\(\s*(\w+)\s+"?([^")\s]+)"?', text, re.I):
        out.setdefault(m.group(1), m.group(2))
    return out


def _subst(s, vars_):
    for _ in range(4):
        s = re.sub(r"\$\{(\w+)\}", lambda m: vars_.get(m.group(1), m.group(0)), s)
    return s


def scan_cmake(ctx, files, log):
    n = 0
    for rel, full in files:
        base = rel.split("/")[-1]
        if base != "CMakeLists.txt" and not base.endswith(".cmake"):
            continue
        if any(rel == p or rel.startswith(p + "/") for p in ctx.exclude_paths):
            continue
        text = open(full, encoding="utf-8", errors="replace").read()
        if not re.search(r"FetchContent_Declare|ExternalProject_Add|CPMAddPackage|CPMFindPackage", text):
            continue
        vars_ = _cmake_vars(text)
        ctx.manifests.append(rel)
        for m in re.finditer(r"\b(FetchContent_Declare|ExternalProject_Add|CPMAddPackage|CPMFindPackage)\s*\((.*?)\)\s*(?:\n|$)",
                             text, re.S | re.I):
            kind, args = m.group(1), _subst(m.group(2), vars_)
            repo = ref = None
            short = re.fullmatch(r'\s*"((?:gh|gl|bb):[^"]+|https?://[^"]+)"\s*', args)
            if short:  # CPM shorthand: gh:owner/repo@1.2.3 or gh:owner/repo#tag
                sm = re.match(r"^(gh|gl|bb):([^@#]+)(?:[@#](.+))?$", short.group(1))
                if sm:
                    host = {"gh": "github.com", "gl": "gitlab.com", "bb": "bitbucket.org"}[sm.group(1)]
                    repo, ref = f"https://{host}/{sm.group(2)}", sm.group(3)
                    if ref and "@" in short.group(1) and re.match(r"^\d", ref):
                        ref = ref  # version; tag lookup tries it and v-prefixed below
            else:
                g = re.search(r"GIT_REPOSITORY\s+\"?([^\s\")]+)", args)
                gh = re.search(r"GITHUB_REPOSITORY\s+\"?([^\s\")]+)", args)
                t = re.search(r"GIT_TAG\s+\"?([^\s\")]+)", args)
                ver = re.search(r"\bVERSION\s+\"?([^\s\")]+)", args)
                url = re.search(r"\bURL\s+\"?([^\s\")]+)", args)
                if g:
                    repo = g.group(1)
                elif gh:
                    repo = "https://github.com/" + gh.group(1)
                ref = t.group(1) if t else (ver.group(1) if ver else None)
                if not repo and url:
                    am = re.search(r"(github\.com|gitlab\.com)/([^/]+)/([^/]+)/(?:-/)?archive/(?:refs/tags/)?(.+?)(?:/[^/]+)?\.(?:tar\.gz|tgz|zip|tar\.xz)$", url.group(1))
                    if am:
                        repo, ref = f"https://{am.group(1)}/{am.group(2)}/{am.group(3)}", am.group(4)
                    else:
                        fm = re.search(r"([A-Za-z][\w+-]*?)[-_]v?(\d+(?:\.\d+)+)\.(?:tar\.gz|tgz|zip|tar\.xz|tar\.bz2)$", url.group(1))
                        key = K.lookup_name(fm.group(1)) if fm else None
                        if key:
                            repo, ref = K.KNOWN[key]["repo"], K.tag_candidates(key, fm.group(2))[0]
                        else:
                            ctx.exclude("Git", url.group(1).split("/")[-1], "", f"{kind} source archive not identified", rel)
                            continue
            if not repo or "${" in repo:
                continue
            if ref and "${" in ref:
                ref = None
            if ref and re.match(r"^\d", ref) and ctx.network:  # bare versions are usually tagged vX.Y.Z
                tags = ls_remote_tags("https://" + (normalize_repo(repo) or ""))
                ref = next((c for c in (ref, "v" + ref) if c in tags), ref)
            if _add_git_dep(ctx, repo, ref, full, f"CMake {kind}"):
                n += 1
    if n:
        log(f"CMake: {n} fetched dependenc{'y' if n == 1 else 'ies'}")


_CONAN_REF = re.compile(r"^([\w.+-]+)/([^@#\s]+)")


def _conan_add(ctx, ref, path, dev, direct, how):
    m = _CONAN_REF.match(ref.strip().strip("'\""))
    if not m:
        return
    name, ver = m.group(1), m.group(2)
    exact = None if ver.startswith("[") else ver
    key = K.lookup_name(name)
    c = ctx.add("ConanCenter", name, exact, path, dev=dev, direct=direct, version_spec=None if exact else ver,
                license=K.license_for(key, exact) if key else None)
    _set(c, technique="manifest-analysis", confidence=1.0 if exact else 0.5, detection=how, known=key,
         cpe=list(K.KNOWN[key]["cpe"]) if key else None,
         headers=K.headers_for(key) if key else [f"{name}.h", f"{name}/"])


def scan_conan(ctx, files):
    for rel, full in files:
        base = rel.split("/")[-1]
        if base not in ("conan.lock", "conanfile.txt", "conanfile.py"):
            continue
        text = open(full, encoding="utf-8", errors="replace").read()
        ctx.manifests.append(rel)
        try:
            if base == "conan.lock":
                d = json.loads(text)
                for sec, dev in (("requires", False), ("build_requires", True), ("python_requires", True)):
                    for r in d.get(sec) or []:
                        _conan_add(ctx, r, full, dev, None, "conan.lock")
                for node in ((d.get("graph_lock") or {}).get("nodes") or {}).values():
                    if node.get("ref"):
                        _conan_add(ctx, node["ref"], full, None, None, "conan.lock (v1)")
            elif base == "conanfile.txt":
                sec = None
                for line in text.splitlines():
                    s = line.split("#")[0].strip()
                    if s.startswith("["):
                        sec = s.strip("[]")
                    elif s and sec in ("requires", "tool_requires", "build_requires", "test_requires"):
                        _conan_add(ctx, s, full, sec != "requires", True, "conanfile.txt")
            else:
                for m in re.finditer(r"""(?:self\.)?(requires|tool_requires|build_requires|test_requires)\s*(?:=|\()\s*([^\n)]*)""", text):
                    for ref in re.findall(r"""["']([\w.+-]+/[^"']+)["']""", m.group(2)):
                        _conan_add(ctx, ref, full, m.group(1) != "requires", True, "conanfile.py")
        except (ValueError, KeyError, AttributeError) as e:
            ctx.warnings.append(f"{rel}: {type(e).__name__}: {e}")


def _vcpkg_baseline(sha: str):
    hit = cache_get("vcpkgbase", sha, 30 * 86400)
    if hit is not None:
        return hit
    try:
        d = http_json(f"https://raw.githubusercontent.com/microsoft/vcpkg/{sha}/versions/baseline.json", timeout=60)
    except HttpError:
        return None
    base = {k: v.get("baseline") for k, v in ((d or {}).get("default") or {}).items()}
    cache_put("vcpkgbase", sha, base)
    return base


def scan_vcpkg(ctx, files, log):
    for rel, full in files:
        if rel.split("/")[-1] != "vcpkg.json":
            continue
        ctx.manifests.append(rel)
        try:
            d = json.loads(open(full, encoding="utf-8", errors="replace").read())
        except ValueError as e:
            ctx.warnings.append(f"{rel}: {e}")
            continue
        if d.get("name"):
            ctx.first_party.add(("vcpkg", d["name"]))
        baseline_sha = d.get("builtin-baseline")
        cfg = os.path.join(os.path.dirname(full), "vcpkg-configuration.json")
        if not baseline_sha and os.path.exists(cfg):
            try:
                reg = (json.loads(open(cfg, encoding="utf-8").read()).get("default-registry") or {})
                if "microsoft/vcpkg" in reg.get("repository", "microsoft/vcpkg") or reg.get("kind") == "builtin":
                    baseline_sha = reg.get("baseline")
            except ValueError:
                pass
        baseline = _vcpkg_baseline(baseline_sha) if (baseline_sha and ctx.network) else None
        overrides = {o.get("name"): o.get("version") or o.get("version-string") or o.get("version-semver") or o.get("version-date")
                     for o in d.get("overrides") or []}
        for dep in d.get("dependencies") or []:
            name = dep if isinstance(dep, str) else dep.get("name")
            if not name:
                continue
            dev = isinstance(dep, dict) and bool(dep.get("host"))
            ver = overrides.get(name) or (baseline or {}).get(name)
            minv = dep.get("version>=") if isinstance(dep, dict) else None
            key = K.lookup_name(name) or ("boost" if name.startswith("boost-") else None)
            c = ctx.add("vcpkg", name, ver, full, dev=dev, direct=True,
                        version_spec=None if ver else (f">= {minv}" if minv else "baseline unknown"),
                        license=K.license_for(key, ver) if key else None)
            how = "override" if name in overrides else ("builtin-baseline" if ver else "declared")
            _set(c, technique="manifest-analysis", confidence=0.9 if ver else 0.4, detection=f"vcpkg.json ({how})",
                 known=key, cpe=list(K.KNOWN[key]["cpe"]) if key else None,
                 headers=K.headers_for(key) if key else [f"{name}.h", f"{name}/"])
        if baseline_sha and baseline is None and ctx.network:
            log(f"  warning: could not fetch vcpkg baseline {baseline_sha[:12]}; versions unknown")


# ============================================================================ vendored C/C++ source
def scan_vendored(ctx, files, log):
    by_dir: dict[str, list] = {}
    for rel, full in files:
        if not rel.lower().endswith(CPP_EXT):
            continue
        parts = rel.split("/")
        for i, p in enumerate(parts[:-1]):
            if p.lower() in VENDOR_DIRS:
                lib_dir = "/".join(parts[:i + 2]) if i + 2 < len(parts) else "/".join(parts[:i + 1])
                by_dir.setdefault(lib_dir, []).append((rel, full))
                break
    if not by_dir:
        return
    log(f"Vendored C/C++: {len(by_dir)} candidate director{'y' if len(by_dir) == 1 else 'ies'}")

    def identify(item):
        lib_dir, members = item
        name = lib_dir.split("/")[-1]
        hashes, headers, texts = [], [], {}
        for rel, full in members[:MAX_HASH_FILES]:
            try:
                with open(full, "rb") as fh:
                    blob = fh.read()
            except OSError:
                continue
            hashes.append({"hash": base64.b64encode(hashlib.md5(blob, usedforsecurity=False).digest()).decode(),
                           "file_path": rel[len(lib_dir) + 1:]})
            base = rel.split("/")[-1]
            if base.lower().endswith((".h", ".hpp", ".hh", ".hxx")):
                headers.append(base)
                if len(blob) < 400_000:
                    texts[base] = blob.decode("utf-8", "replace")
        match = determine_version(name, hashes) if ctx.network and hashes else None
        return lib_dir, name, match, headers, texts

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(identify, sorted(by_dir.items())))
    for lib_dir, name, match, headers, texts in results:
        ctx.exclude_paths.add(lib_dir)
        loc = os.path.join(ctx.root, lib_dir)
        hdrs = sorted(set(headers))[:300] + [name + "/"]
        own = (normalize_repo(ctx.repo_url) or "").lower() if ctx.repo_url else ""
        if match and normalize_repo(match["repo_info"]["address"]).lower() == own:
            match = None  # matched the scanned project's own history: not a third-party library
        if match and match.get("score", 0) >= 0.4:
            ri = match["repo_info"]
            repo = normalize_repo(ri["address"])
            ver = ri.get("version") or tag_to_version(ri.get("tag") or "", repo.split("/")[-1]) or ri["commit"][:12]
            key = K.lookup_repo(repo)
            c = ctx.add("Git", repo, ver, loc, direct=True, license=K.license_for(key, ver) if key else None)
            _set(c, technique="hash-comparison", confidence=round(float(match["score"]), 2), commit=ri.get("commit"),
                 osv_commit=ri.get("commit"), repo=ri["address"], tag=ri.get("tag"), location=lib_dir, headers=hdrs,
                 detection=f"vendored source matched upstream release by file hashes ({match['score']:.0%} of files)",
                 known=key, cpe=list(K.KNOWN[key]["cpe"]) if key else None)
            continue
        key = K.lookup_name(name)
        ver = None
        for k in ([key] if key else []) + [k for k in K.KNOWN if k != key]:
            vh = K.KNOWN[k].get("vheader")
            if vh and vh[0] in texts:
                ver = K.version_from_header(k, texts[vh[0]])
                if ver:
                    key = k
                    break
        if key and ver:
            repo = normalize_repo(K.KNOWN[key]["repo"])
            c = ctx.add("Git", repo, ver, loc, direct=True, license=K.license_for(key, ver))
            _set(c, technique="source-code-analysis", confidence=0.7, location=lib_dir, headers=hdrs, known=key,
                 cpe=list(K.KNOWN[key]["cpe"]), detection="vendored source identified by its version header (may be modified)")
        else:
            ctx.exclude("Git", lib_dir, "", "vendored C/C++ source not identified", loc)


# ============================================================================ entry points
def scan_artifacts(ctx, log):
    scan_submodules(ctx, log)
    files = list(_walk(ctx.root, skip_rel=tuple(ctx.exclude_paths)))
    scan_binaries(ctx, files, log)
    scan_cmake(ctx, files, log)
    scan_conan(ctx, files)
    scan_vcpkg(ctx, files, log)
    scan_vendored(ctx, files, log)


def resolve_upstream(components, log, network=True):
    """Known C/C++ libraries found via Conan/vcpkg/binaries/headers: map version -> upstream tag -> commit,
    so OSV can be queried by commit. Leaves the NVD CPE in place as a fallback."""
    todo = [c for c in components if c.extra.get("known") and c.version and not c.extra.get("osv_commit")]
    if not todo or not network:
        return
    log(f"Resolving {len(todo)} C/C++ librar{'y' if len(todo) == 1 else 'ies'} to upstream commits")

    def work(c):
        key = c.extra["known"]
        tags = ls_remote_tags(K.KNOWN[key]["repo"])
        for t in K.tag_candidates(key, c.version):
            if t in tags:
                return c, t, tags[t]
        return c, None, None
    with ThreadPoolExecutor(max_workers=6) as pool:
        for c, tag, sha in pool.map(work, todo):
            if sha:
                _set(c, osv_commit=sha, commit=sha, tag=tag, repo=K.KNOWN[c.extra["known"]]["repo"])


__all__ = ["scan_artifacts", "resolve_upstream", "version_key"]
