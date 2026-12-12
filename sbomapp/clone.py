"""Shallow-clone a repository at a branch, tag or commit."""
from __future__ import annotations

import base64
import os
import re
import shutil
import stat
import subprocess
from urllib.parse import urlparse


class CloneError(Exception):
    pass


def normalize_repo_url(raw: str) -> str:
    raw = (raw or "").strip()
    if re.fullmatch(r"[\w.-]+/[\w.-]+", raw):
        raw = f"https://github.com/{raw}"
    p = urlparse(raw)
    if p.scheme != "https" or not p.hostname:
        raise CloneError("Use an https:// repository URL or owner/repo.")
    if p.username or p.password:
        raise CloneError("Don't put credentials in the URL; use the access token field instead.")
    path = p.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if not re.fullmatch(r"(/[\w.\-~]+){2,}", path):
        raise CloneError("That doesn't look like a repository URL (expected https://host/owner/repo).")
    return f"https://{p.netloc}{path}"


def _git(args, cwd, env, timeout=900):
    proc = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        raise CloneError(msg[-1] if msg else f"git {args[0]} failed")
    return proc.stdout.strip()


def clone_repo(url: str, ref: str | None, token: str | None, dest: str) -> dict:
    """Fetch exactly one commit (depth 1). Works for branches, tags and commit SHAs."""
    env = os.environ.copy()
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GCM_INTERACTIVE": "never"})
    host = urlparse(url).netloc
    cfg = [("core.symlinks", "false"), ("core.autocrlf", "false"), ("advice.detachedHead", "false")]
    if token:
        # Header scoped to this host only, passed via env so it never shows on a command line or on disk.
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        cfg.append((f"http.https://{host}/.extraHeader", f"Authorization: Basic {basic}"))
    env["GIT_CONFIG_COUNT"] = str(len(cfg))
    for i, (k, v) in enumerate(cfg):
        env[f"GIT_CONFIG_KEY_{i}"] = k
        env[f"GIT_CONFIG_VALUE_{i}"] = v

    os.makedirs(dest, exist_ok=True)
    _git(["init", "-q"], dest, env)
    _git(["remote", "add", "origin", url], dest, env)
    target = (ref or "").strip() or "HEAD"
    if target.startswith("-"):
        raise CloneError("Invalid ref.")
    try:
        _git(["fetch", "-q", "--depth", "1", "--no-tags", "origin", target], dest, env)
    except CloneError as e:
        hint = " (private repo? add a token)" if "Authentication" in str(e) or "not found" in str(e).lower() else ""
        raise CloneError(f"Could not fetch {target}: {e}{hint}") from e
    skipped = _checkout(dest, env)
    sha = _git(["rev-parse", "FETCH_HEAD"], dest, env)
    when = _git(["log", "-1", "--format=%cI", "FETCH_HEAD"], dest, env)
    return {"commit": sha, "commit_date": when, "ref": target, "skipped_paths": skipped}


_BAD_COMPONENT = re.compile(r'[<>:"|?*\x00-\x1f]|[ .]$|^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$', re.I)


def _checkout(dest, env) -> list[str]:
    """Check out FETCH_HEAD. If git refuses a path the OS can't represent (e.g. a folder name ending in
    a space on Windows), fall back to extracting the commit with `git archive`, skipping only those
    paths. git's own path protections are never disabled."""
    try:
        _git(["checkout", "-q", "FETCH_HEAD"], dest, env)
        return []
    except CloneError as e:
        if "invalid path" not in str(e):
            raise
    # Plumbing commands read objects without git's checkout path checks; we apply our own below.
    listing = subprocess.run(["git", "ls-tree", "-r", "-z", "--full-tree", "FETCH_HEAD"], cwd=dest, env=env,
                             capture_output=True, timeout=600)
    if listing.returncode != 0:
        raise CloneError("git ls-tree failed: " + listing.stderr.decode(errors="replace").strip()[-300:])
    root = os.path.realpath(dest)
    skipped, blobs = [], []
    for entry in listing.stdout.split(b"\0"):
        if not entry:
            continue
        meta, _, raw_path = entry.partition(b"\t")
        mode, otype, sha = meta.decode().split()
        path = raw_path.decode("utf-8", errors="replace")
        parts = path.split("/")
        if otype != "blob":
            continue  # submodules (commit objects) are not fetched
        if mode == "120000" or any(_BAD_COMPONENT.search(p) for p in parts) or ".git" in parts or ".." in parts:
            skipped.append(path)
            continue
        target = os.path.realpath(os.path.join(root, *parts))
        if not target.startswith(root + os.sep):
            skipped.append(path)
            continue
        blobs.append((sha, target))
    proc = subprocess.Popen(["git", "cat-file", "--batch"], cwd=dest, env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for sha, target in blobs:
            proc.stdin.write(sha.encode() + b"\n")
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            if len(header) != 3:
                raise CloneError(f"git cat-file returned an unexpected header for {sha}")
            size = int(header[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)  # trailing newline
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as out:
                out.write(data)
    finally:
        proc.stdin.close()
        proc.wait(timeout=60)
    return skipped


def remove_tree(path: str) -> None:
    def onexc(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    if os.path.isdir(path):
        try:
            shutil.rmtree(path, onexc=onexc)
        except TypeError:  # Python < 3.12
            shutil.rmtree(path, onerror=onexc)
