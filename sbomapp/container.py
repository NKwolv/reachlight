"""Container image scanning without Docker.

Pulls an image straight from its registry (Docker Hub, GHCR, Quay, any OCI v2 registry; anonymous or token),
streams each layer once and extracts only what identifies software: OS package databases, language package
metadata, lockfiles, app archives (.jar/.war/.nupkg) and .NET *.deps.json. Whiteouts are applied so deleted
files don't count. Nothing from the image is executed.

OS packages:  dpkg (Debian, Ubuntu, distroless), apk (Alpine, Wolfi, Chainguard), rpm sqlite db (Rocky, Alma, Fedora...)
Language:     Python dist-info/egg-info, node_modules package.json, Ruby gemspecs, .NET deps.json, JARs, lockfiles
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import struct
import tarfile
import urllib.error
import urllib.request

from .util import USER_AGENT, open_url

MAX_TOTAL = 6 * 1024 ** 3       # stop after 6 GB of compressed layers
MAX_FILE = 256 * 1024 ** 2      # skip individual files above 256 MB
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])

KEEP = [re.compile(p) for p in (
    r"(^|/)etc/os-release$", r"(^|/)usr/lib/os-release$", r"^etc/alpine-release$", r"^etc/debian_version$",
    r"^var/lib/dpkg/status$", r"^var/lib/dpkg/status\.d/[^/]+$", r"^usr/share/doc/[^/]+/copyright$",
    r"^lib/apk/db/installed$", r"^usr/lib/apk/db/installed$",
    r"^(usr/lib/sysimage|var/lib)/rpm/rpmdb\.sqlite$",
    r"\.dist-info/(METADATA|RECORD)$", r"\.egg-info/PKG-INFO$",
    r"(^|/)node_modules/(@[^/]+/)?[^/@][^/]*/package\.json$",
    r"/specifications/[^/]+\.gemspec$",
    r"\.deps\.json$",
    r"\.(jar|war|ear|nupkg)$",
    r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|uv\.lock|go\.mod|"
    r"Cargo\.lock|Gemfile\.lock|composer\.lock|pom\.xml|packages\.lock\.json|pubspec\.lock|mix\.lock)$",
)]


class ImageError(Exception):
    pass


def parse_ref(ref: str):
    ref = ref.strip()
    if not re.fullmatch(r"[\w.\-/:@]+", ref) or ref.startswith("-"):
        raise ImageError("Invalid image reference")
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    first = ref.split("/")[0]
    if "/" in ref and ("." in first or ":" in first or first == "localhost"):
        registry, repo = first, ref[len(first) + 1:]
    else:
        registry, repo = "registry-1.docker.io", ref
    tag = "latest"
    if ":" in repo.split("/")[-1]:
        repo, tag = repo.rsplit(":", 1)
    if registry == "registry-1.docker.io" and "/" not in repo:
        repo = "library/" + repo
    if registry == "docker.io":
        registry = "registry-1.docker.io"
    return registry, repo, digest or tag, tag


class Registry:
    def __init__(self, registry, repo, token=None):
        self.base, self.repo, self.user_token, self.bearer = f"https://{registry}", repo, token, None

    def _req(self, url, accept=None, stream=False):
        for attempt in range(2):
            h = {"User-Agent": USER_AGENT}
            if accept:
                h["Accept"] = accept
            if self.bearer:
                h["Authorization"] = f"Bearer {self.bearer}"
            try:
                return open_url(urllib.request.Request(url, headers=h), 120)  # https URL built from a validated registry reference
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0:
                    self._auth(e.headers.get("WWW-Authenticate", ""))
                    continue
                raise ImageError(f"{url.split('/v2/')[-1][:80]}: HTTP {e.code}") from e
        raise ImageError("authentication failed")

    def _auth(self, header):
        m = dict(re.findall(r'(\w+)="([^"]*)"', header))
        if not m.get("realm", "").startswith("https://"):
            raise ImageError("registry requires an unsupported auth scheme")
        q = f"{m['realm']}?service={urllib.request.quote(m.get('service', ''))}&scope=repository:{self.repo}:pull"
        h = {"User-Agent": USER_AGENT}
        if self.user_token:
            import base64
            h["Authorization"] = "Basic " + base64.b64encode(f"token:{self.user_token}".encode()).decode()
        with open_url(urllib.request.Request(q, headers=h), 60) as r:  # token realm is checked to be https above
            d = json.loads(r.read())
        self.bearer = d.get("token") or d.get("access_token")

    def json(self, path, accept=ACCEPT):
        with self._req(f"{self.base}/v2/{self.repo}/{path}", accept) as r:
            return json.loads(r.read()), r.headers.get("Docker-Content-Digest")

    def blob(self, digest):
        return self._req(f"{self.base}/v2/{self.repo}/blobs/{digest}")


def _wanted(path: str) -> bool:
    return any(p.search(path) for p in KEEP)


def pull_and_extract(ref: str, dest: str, log, token=None, platform=("linux", "amd64")) -> dict:
    registry, repo, reference, tag = parse_ref(ref)
    reg = Registry(registry, repo, token)
    log(f"Pulling {registry}/{repo}:{tag} (registry API, selective extraction)")
    man, digest = reg.json(f"manifests/{reference}")
    if man.get("manifests"):  # multi-arch index
        pick = next((m for m in man["manifests"] if (m.get("platform") or {}).get("os") == platform[0]
                     and (m.get("platform") or {}).get("architecture") == platform[1]), None) or man["manifests"][0]
        log(f"  multi-arch image: using {pick.get('platform', {}).get('os')}/{pick.get('platform', {}).get('architecture')}")
        man, digest = reg.json(f"manifests/{pick['digest']}")
        digest = pick["digest"]
    cfg = {}
    if man.get("config", {}).get("digest"):
        with reg.blob(man["config"]["digest"]) as r:
            cfg = json.loads(r.read())
    root = os.path.realpath(dest)
    total, kept = 0, 0
    layers = man.get("layers") or []
    for i, layer in enumerate(layers, 1):
        mt = layer.get("mediaType", "")
        if "zstd" in mt:
            log(f"  warning: layer {i} is zstd-compressed (not supported by Python's tarfile); skipped")
            continue
        total += layer.get("size", 0)
        if total > MAX_TOTAL:
            raise ImageError("image larger than 6 GB; aborting")
        log(f"  layer {i}/{len(layers)} ({layer.get('size', 0) / 1e6:.1f} MB)")
        with reg.blob(layer["digest"]) as resp, tarfile.open(fileobj=resp, mode="r|*") as tar:
            for m in tar:
                name = m.name.lstrip("./").lstrip("/")
                parts = name.split("/")
                if ".." in parts or not name:
                    continue
                base = parts[-1]
                if base.startswith(".wh."):  # whiteouts from this layer delete files of lower layers
                    target = os.path.join(root, *parts[:-1], base[4:]) if base != ".wh..wh..opq" else os.path.join(root, *parts[:-1])
                    _remove(target, opaque=base == ".wh..wh..opq")
                    continue
                if not m.isfile() or m.size > MAX_FILE or not _wanted(name):
                    continue
                target = os.path.realpath(os.path.join(root, *parts))
                if not target.startswith(root + os.sep):
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = tar.extractfile(m)
                if src is None:
                    continue
                with open(target, "wb") as out:
                    while chunk := src.read(1 << 20):
                        out.write(chunk)
                kept += 1
    log(f"Extracted {kept} identifying files from {len(layers)} layer(s) ({total / 1e6:.0f} MB pulled)")
    short_repo = repo.removeprefix("library/")
    display = (short_repo if registry == "registry-1.docker.io" else f"{registry}/{repo}") + f":{tag}"
    return {"display": display, "name": short_repo.split("/")[-1], "registry": registry, "repository": repo, "tag": tag,
            "digest": digest or "", "created": cfg.get("created"), "os": cfg.get("os"), "architecture": cfg.get("architecture")}


def _remove(path, opaque=False):
    import shutil
    if opaque:
        if os.path.isdir(path):
            for x in os.listdir(path):
                p = os.path.join(path, x)
                shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
        return
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)
    elif os.path.exists(path):
        os.remove(path)


# ============================================================================ installed-package parsers
def _os_release(root):
    for p in ("etc/os-release", "usr/lib/os-release"):
        f = os.path.join(root, p)
        if os.path.exists(f):
            out = {}
            for line in open(f, encoding="utf-8", errors="replace"):
                if "=" in line:
                    k, _, v = line.strip().partition("=")
                    out[k] = v.strip('"')
            return out
    return {}


def osv_ecosystem(osr: dict) -> tuple[str | None, str | None]:
    """(OSV ecosystem, purl namespace) for the image's distribution."""
    i, v = osr.get("ID", "").lower(), osr.get("VERSION_ID", "")
    if i == "debian" and v:
        return f"Debian:{v.split('.')[0]}", "debian"
    if i == "ubuntu" and v:
        return f"Ubuntu:{v}" + (":LTS" if "LTS" in osr.get("VERSION", "") else ""), "ubuntu"
    if i == "alpine" and v:
        return f"Alpine:v{'.'.join(v.split('.')[:2])}", "alpine"
    if i == "wolfi":
        return "Wolfi", "wolfi"
    if i == "chainguard":
        return "Chainguard", "chainguard"
    if i == "rocky" and v:
        return f"Rocky Linux:{v.split('.')[0]}", "rocky"
    if i == "almalinux" and v:
        return f"AlmaLinux:{v.split('.')[0]}", "almalinux"
    if i in ("opensuse-leap",) and v:
        return f"openSUSE:Leap {v}", "opensuse"
    return None, i or None


def _dpkg_licenses(root, pkg):
    f = os.path.join(root, "usr/share/doc", pkg, "copyright")
    if not os.path.exists(f):
        return None
    lic = []
    for line in open(f, encoding="utf-8", errors="replace"):
        m = re.match(r"^License:\s*(\S[^\n]*)", line)
        if m and m.group(1).strip() not in lic:
            lic.append(m.group(1).strip())
    return " AND ".join(lic[:4]) or None


def parse_dpkg(root):
    texts = []
    st = os.path.join(root, "var/lib/dpkg/status")
    if os.path.exists(st):
        texts.append(open(st, encoding="utf-8", errors="replace").read())
    sd = os.path.join(root, "var/lib/dpkg/status.d")
    if os.path.isdir(sd):
        for f in os.listdir(sd):
            if not f.endswith(".md5sums"):
                texts.append(open(os.path.join(sd, f), encoding="utf-8", errors="replace").read())
    pkgs = []
    for text in texts:
        for para in re.split(r"\n\s*\n", text):
            fields = dict(re.findall(r"^([\w-]+):\s*(.*)$", para, re.M))
            if not fields.get("Package") or "installed" not in fields.get("Status", "install ok installed"):
                continue
            src, src_ver = fields.get("Source", fields["Package"]), fields.get("Version")
            m = re.match(r"^(\S+)\s*\((.+)\)$", src)
            if m:
                src, src_ver = m.group(1), m.group(2)
            pkgs.append({"name": src.split()[0], "version": src_ver, "binary": fields["Package"],
                         "license": _dpkg_licenses(root, fields["Package"])})
    return pkgs


def parse_apk(root):
    for p in ("lib/apk/db/installed", "usr/lib/apk/db/installed"):
        f = os.path.join(root, p)
        if os.path.exists(f):
            pkgs, cur = [], {}
            for line in open(f, encoding="utf-8", errors="replace").read().splitlines() + [""]:
                if not line.strip():
                    if cur.get("P"):
                        pkgs.append({"name": cur.get("o") or cur["P"], "version": cur.get("V"), "binary": cur["P"],
                                     "license": cur.get("L")})
                    cur = {}
                elif len(line) > 2 and line[1] == ":":
                    cur.setdefault(line[0], line[2:])
            return pkgs
    return []


_RPM_TAGS = {1000: "name", 1001: "version", 1002: "release", 1003: "epoch", 1014: "license", 1044: "sourcerpm"}


def _rpm_header(blob: bytes) -> dict:
    il, dl = struct.unpack(">II", blob[:8])
    data_start = 8 + il * 16
    out = {}
    for i in range(il):
        tag, typ, off, cnt = struct.unpack(">IIII", blob[8 + i * 16: 24 + i * 16])
        if tag not in _RPM_TAGS:
            continue
        pos = data_start + off
        if typ == 4:  # INT32
            out[_RPM_TAGS[tag]] = struct.unpack(">I", blob[pos:pos + 4])[0]
        elif typ in (6, 8, 9):  # STRING / STRING_ARRAY / I18NSTRING
            out[_RPM_TAGS[tag]] = blob[pos:blob.index(b"\0", pos)].decode("utf-8", "replace")
    return out


def parse_rpm(root):
    for p in ("usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"):
        f = os.path.join(root, p)
        if os.path.exists(f):
            con = sqlite3.connect(f"file:{f}?mode=ro", uri=True)
            try:
                rows = con.execute("SELECT blob FROM Packages").fetchall()
            finally:
                con.close()
            pkgs = []
            for (blob,) in rows:
                h = _rpm_header(bytes(blob))
                if h.get("name") and h.get("version") and h["name"] != "gpg-pubkey":
                    ver = f"{h['version']}-{h.get('release', '')}".rstrip("-")
                    if h.get("epoch"):
                        ver = f"{h['epoch']}:{ver}"
                    pkgs.append({"name": h["name"], "version": ver, "binary": h["name"], "license": h.get("license")})
            return pkgs
    return []


def scan_installed(ctx, root, image_meta, log):
    """Add OS and language packages installed in the image to the parse context."""
    osr = _os_release(root)
    eco, ns = osv_ecosystem(osr)
    image_meta["distro"] = osr.get("PRETTY_NAME") or osr.get("ID")
    os_pkgs = parse_dpkg(root) or parse_apk(root) or parse_rpm(root)
    if os_pkgs and not eco:
        ctx.warnings.append(f"OS '{osr.get('ID', 'unknown')}' has no OSV ecosystem mapping; its {len(os_pkgs)} packages are listed without CVE matching")
    if not os_pkgs and os.path.isdir(os.path.join(root, "var/lib/rpm")):
        ctx.warnings.append("RPM database in legacy (BerkeleyDB/ndb) format is not supported; OS packages not listed")
    seen = set()
    for p in os_pkgs:
        k = (p["name"], p["version"])
        if k in seen or not p["version"]:
            continue
        seen.add(k)
        c = ctx.add(eco or f"os:{ns or 'unknown'}", p["name"], p["version"], os.path.join(root, "var/lib"), license=p.get("license"))
        c.extra.update({"os_package": True, "osv": bool(eco), "distro": ns, "distro_version": osr.get("VERSION_ID"),
                        "detection": "OS package database", "technique": "manifest-analysis", "confidence": 1.0,
                        "binaries": sorted(set(c.extra.get("binaries", [])) | {p["binary"]})})
    if os_pkgs:
        log(f"OS packages: {len(seen)} ({image_meta['distro'] or 'unknown distro'}{', OSV: ' + eco if eco else ''})")

    n_lang = 0
    for d, _dirs, files in os.walk(root):
        rel_d = os.path.relpath(d, root).replace("\\", "/")
        for f in files:
            full = os.path.join(d, f)
            try:
                if f == "METADATA" and rel_d.endswith(".dist-info") or f == "PKG-INFO" and rel_d.endswith(".egg-info"):
                    meta = open(full, encoding="utf-8", errors="replace").read().split("\n\n")[0]
                    kv = dict(re.findall(r"^(Name|Version|License|License-Expression):\s*(.+)$", meta, re.M))
                    if kv.get("Name") and kv.get("Version"):
                        c = ctx.add("PyPI", kv["Name"], kv["Version"], full, license=kv.get("License-Expression") or kv.get("License"))
                        c.extra.update(detection="installed Python package (dist-info)", technique="manifest-analysis", confidence=1.0)
                        n_lang += 1
                elif f == "package.json" and "/node_modules/" in "/" + rel_d + "/":
                    d_ = json.load(open(full, encoding="utf-8", errors="replace"))
                    if d_.get("name") and d_.get("version") and not d_.get("private"):
                        lic = d_.get("license")
                        lic = lic.get("type") if isinstance(lic, dict) else lic
                        c = ctx.add("npm", d_["name"], d_["version"], full, license=lic if isinstance(lic, str) else None)
                        c.extra.update(detection="installed npm package", technique="manifest-analysis", confidence=1.0)
                        if any(k in (d_.get("scripts") or {}) for k in ("preinstall", "install", "postinstall")):
                            c.extra["install_script"] = True
                        n_lang += 1
                elif f.endswith(".gemspec") and rel_d.endswith("specifications"):
                    m = re.match(r"^(.+)-(\d[\w.]*)\.gemspec$", f)
                    if m:
                        c = ctx.add("RubyGems", m.group(1), m.group(2), full)
                        c.extra.update(detection="installed gem (specification)", technique="manifest-analysis", confidence=1.0)
                        n_lang += 1
                elif f.endswith(".deps.json"):
                    d_ = json.load(open(full, encoding="utf-8", errors="replace"))
                    for key, lib in (d_.get("libraries") or {}).items():
                        if lib.get("type") == "package" and "/" in key:
                            n, v = key.split("/", 1)
                            c = ctx.add("NuGet", n, v, full)
                            c.extra.update(detection=".NET deps.json", technique="manifest-analysis", confidence=1.0)
                            n_lang += 1
            except (ValueError, OSError, UnicodeError):
                continue
    if n_lang:
        log(f"Installed language packages: {n_lang}")
