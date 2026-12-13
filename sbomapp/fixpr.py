"""Open a GitHub pull request that upgrades one package.

Nothing from the repository is executed. Files are read and written through the GitHub API; for npm, the lockfile is
regenerated from package.json and package-lock.json alone (no .npmrc, no scripts). The pull request's own CI runs
the tests. The token is used for the request and never stored.
"""
from __future__ import annotations

import base64
import difflib
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from urllib.parse import quote

from .util import USER_AGENT

API = "https://api.github.com"
_NAME = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9._\-/:]{0,200}$")
_VERSION = re.compile(r"^[0-9][A-Za-z0-9._+\-]{0,60}$")


class FixError(ValueError):
    pass


def _api(method: str, path: str, token: str | None, body: dict | None = None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT, "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=40) as resp:  # nosec B310 - fixed https host
            return json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        why = {401: "GitHub rejected the token", 403: "GitHub refused: the token lacks permission, or the rate limit is used up",
               404: "not found on GitHub (private repository without a token?)", 422: "GitHub refused the request (does the branch already exist?)"}
        raise FixError(why.get(e.code, f"GitHub error {e.code}")) from None
    except (urllib.error.URLError, TimeoutError) as e:
        raise FixError("could not reach GitHub") from e


def repo_slug(url: str) -> str:
    m = re.fullmatch(r"https://github\.com/([\w.\-]+)/([\w.\-]+?)(?:\.git)?/?", url or "")
    if not m:
        raise FixError("pull requests work only for github.com repositories")
    return f"{m.group(1)}/{m.group(2)}"


# ---------------------------------------------------------------- manifest edits (pure functions)
def edit_requirements(text: str, name: str, version: str) -> str:
    wanted = re.sub(r"[-_.]+", "-", name).lower()
    out = []
    for line in text.split("\n"):
        m = re.match(r"^(\s*)([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?(\s*==\s*)([^\s;#\\]+)(.*)$", line)
        if m and re.sub(r"[-_.]+", "-", m.group(2)).lower() == wanted and "--hash" not in line and not m.group(6).rstrip().endswith("\\"):
            line = f"{m.group(1)}{m.group(2)}{m.group(3) or ''}{m.group(4)}{version}{m.group(6)}"
        out.append(line)
    return "\n".join(out)


def edit_package_json(text: str, name: str, version: str) -> str:
    """Change only the version text of a direct dependency, keeping the file's formatting and range prefix."""
    data = json.loads(text)
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        spec = (data.get(section) or {}).get(name)
        m = re.fullmatch(r"([\^~]|>=)?v?\d[\w.\-+]*", spec or "")
        if not m:
            continue
        block = re.search(rf'"{section}"\s*:\s*\{{[^{{}}]*\}}', text)
        if block:
            new = re.sub(rf'("{re.escape(name)}"\s*:\s*"){re.escape(spec)}(")', lambda g: g.group(1) + (m.group(1) or "") + version + g.group(2), block.group(0))
            text = text[:block.start()] + new + text[block.end():]
    return text


def edit_pom(text: str, name: str, version: str) -> str:
    """Update an explicit <version>, or the property it refers to. Versions managed by a parent POM are left alone."""
    group, _, artifact = name.partition(":")
    for dep in re.finditer(r"<dependency>.*?</dependency>", text, re.S):
        block = dep.group(0)
        if f"<groupId>{group}</groupId>" not in block or f"<artifactId>{artifact}</artifactId>" not in block:
            continue
        v = re.search(r"<version>\s*([^<]+?)\s*</version>", block)
        if not v:
            continue
        prop = re.fullmatch(r"\$\{([\w.\-]+)\}", v.group(1))
        if prop:
            tag = re.escape(prop.group(1))
            return re.sub(rf"(<{tag}>)[^<]*(</{tag}>)", lambda g: g.group(1) + version + g.group(2), text, count=1)
        new = block[:v.start(1)] + version + block[v.end(1):]
        return text[:dep.start()] + new + text[dep.end():]
    return text


def _editor(ecosystem: str, path: str):
    base = path.rsplit("/", 1)[-1].lower()
    if ecosystem == "PyPI" and base.startswith("requirements") and base.endswith((".txt", ".in")):
        return edit_requirements
    if ecosystem == "npm" and base == "package.json":
        return edit_package_json
    if ecosystem == "Maven" and base == "pom.xml":
        return edit_pom
    return None


def _decode(blob: dict):
    raw = base64.b64decode(blob["content"])
    for bom, enc in ((b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig")):
        if raw.startswith(bom):
            return raw.decode(enc), enc
    return raw.decode("utf-8"), "utf-8"


def _npm_lock(package_json: str, lock: str) -> str | None:
    """Regenerate package-lock.json in an empty folder holding only these two files."""
    npm = shutil.which("npm")
    if not npm:
        return None
    data = json.loads(package_json)
    specs = [s for k in ("dependencies", "devDependencies", "optionalDependencies") for s in (data.get(k) or {}).values()]
    if any(re.match(r"(git|file|link|https?|workspace|github)[:+]|[\w\-]+/[\w\-]", str(s)) for s in specs):
        return None  # non-registry sources would make npm fetch code from elsewhere
    with tempfile.TemporaryDirectory(prefix="reachlight-npm-") as d:
        for fname, content in (("package.json", package_json), ("package-lock.json", lock)):
            with open(os.path.join(d, fname), "w", encoding="utf-8", newline="") as fh:
                fh.write(content)
        try:
            done = subprocess.run([npm, "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund",
                                   "--registry=https://registry.npmjs.org/"], cwd=d, capture_output=True, timeout=300)
        except (subprocess.TimeoutExpired, OSError):
            return None
        if done.returncode != 0:
            return None
        with open(os.path.join(d, "package-lock.json"), encoding="utf-8", newline="") as fh:
            return fh.read()


# ---------------------------------------------------------------- plan and open
def plan(report: dict, component_key: str, target: str, token: str | None = None, api=_api) -> dict:
    """What the pull request would change. Reads from GitHub; writes nothing."""
    comp = next((c for c in report["components"] if c["key"] == component_key), None)
    if not comp:
        raise FixError("package not found in this check")
    findings = [f for f in report["findings"] if f["component"] == component_key]
    if target not in {f.get("recommended_version") for f in findings}:
        raise FixError("that version isn't a recommended fix for this package")
    name, ecosystem = comp["name"], comp["ecosystem"]
    if not _NAME.match(name) or not _VERSION.match(target):
        raise FixError("the package name or version has characters that aren't safe to write into a file")
    slug = repo_slug(report["repo"])
    repo = api("GET", f"/repos/{slug}", token)
    base = report.get("ref") if report.get("ref") not in (None, "", "HEAD") else repo["default_branch"]
    head = api("GET", f"/repos/{slug}/git/ref/heads/{quote(base, safe='/')}", token)["object"]["sha"]
    paths = [p for p in comp.get("files", []) if _editor(ecosystem, p) or (ecosystem == "npm" and p.endswith("package-lock.json"))]
    if ecosystem == "npm":  # the lockfile lists the package; the manifest sits next to it
        paths += [p[: -len("package-lock.json")] + "package.json" for p in paths if p.endswith("package-lock.json")]
    elif ecosystem == "PyPI":
        paths = paths or ["requirements.txt"]
    changes, notes = {}, []
    for path in sorted(set(paths)):
        edit = _editor(ecosystem, path)
        if not edit:
            continue
        blob = api("GET", f"/repos/{slug}/contents/{quote(path, safe='/')}?ref={head}", token)
        text, encoding = _decode(blob)
        crlf = "\r\n" in text
        new = edit(text.replace("\r\n", "\n"), name, target)
        if crlf:
            new = new.replace("\n", "\r\n")
        if new == text:
            continue
        changes[path] = {"old": text, "new": new, "encoding": encoding}
        if ecosystem == "npm":
            lock_path = path[: -len("package.json")] + "package-lock.json"
            try:
                lock_blob = api("GET", f"/repos/{slug}/contents/{quote(lock_path, safe='/')}?ref={head}", token)
            except FixError:
                continue
            lock, lock_enc = _decode(lock_blob)
            new_lock = _npm_lock(new, lock)
            if new_lock and new_lock != lock:
                changes[lock_path] = {"old": lock, "new": new_lock, "encoding": lock_enc}
            else:
                notes.append(f"{lock_path} could not be updated here; run `npm install` on the branch before merging.")
    if not changes:
        raise FixError("couldn't find an editable declaration of this package. It may be indirect, unpinned or managed elsewhere; "
                       "use the upgrade command on your own checkout")
    cleared = sorted({f["id"] for f in findings if f.get("recommended_version")})
    safe = re.sub(r"[^A-Za-z0-9._\-]+", "-", f"{name}-{target}").strip("-.")
    body = [f"Upgrades `{name}` from `{comp.get('version')}` to `{target}`.", "", f"Fixes {len(cleared)} known issue(s): "
            + ", ".join(cleared[:30]), "", "Reachlight changed the version only. Let CI run the tests before merging."] + notes
    diff = "".join("".join(difflib.unified_diff(c["old"].splitlines(True), c["new"].splitlines(True), f"a/{p}", f"b/{p}", n=2))
                   for p, c in changes.items() if not p.endswith("package-lock.json"))
    return {"slug": slug, "base": base, "base_sha": head, "branch": f"reachlight/upgrade-{safe}", "title": f"Upgrade {name} to {target}",
            "body": "\n".join(body), "changes": changes, "files": sorted(changes), "notes": notes, "diff": diff[:20000]}


def open_pr(p: dict, token: str, api=_api) -> str:
    """Create a branch, one commit and the pull request. Returns its URL."""
    if not token:
        raise FixError("a GitHub token with permission to write to this repository is required")
    slug = p["slug"]
    parent = api("GET", f"/repos/{slug}/git/commits/{p['base_sha']}", token)
    tree = []
    for path, c in p["changes"].items():
        blob = api("POST", f"/repos/{slug}/git/blobs", token,
                   {"content": base64.b64encode(c["new"].encode(c["encoding"])).decode(), "encoding": "base64"})
        tree.append({"path": path, "mode": "100644", "type": "blob", "sha": blob["sha"]})
    new_tree = api("POST", f"/repos/{slug}/git/trees", token, {"base_tree": parent["tree"]["sha"], "tree": tree})
    commit = api("POST", f"/repos/{slug}/git/commits", token,
                 {"message": p["title"], "tree": new_tree["sha"], "parents": [p["base_sha"]]})
    api("POST", f"/repos/{slug}/git/refs", token, {"ref": f"refs/heads/{p['branch']}", "sha": commit["sha"]})
    pr = api("POST", f"/repos/{slug}/pulls", token, {"title": p["title"], "head": p["branch"], "base": p["base"], "body": p["body"]})
    return pr["html_url"]


def public(p: dict) -> dict:
    return {k: p[k] for k in ("slug", "base", "branch", "title", "body", "files", "notes", "diff", "base_sha")}
