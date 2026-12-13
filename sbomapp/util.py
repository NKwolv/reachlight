"""Shared helpers: HTTP with retries, a small on-disk cache, version ordering."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

USER_AGENT = "reachlight/1.0"
DATA_DIR = Path(os.environ.get("SBOM_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
CACHE_DIR = DATA_DIR / "cache"


class HttpError(Exception):
    pass


_SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-api-key", "apikey"}


class _KeepSecretsHome(urllib.request.HTTPRedirectHandler):
    """urllib copies every header to a redirect target. Drop keys and tokens when it is a different server."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if old.scheme == "https" and new.scheme != "https":
            raise urllib.error.HTTPError(req.full_url, code, "refused a redirect from https to http", headers, fp)
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        ports = {"http": 80, "https": 443}
        same = old.hostname == new.hostname and (
            (old.scheme == new.scheme and (old.port or ports.get(old.scheme)) == (new.port or ports.get(new.scheme)))
            or (old.scheme == "http" and new.scheme == "https" and old.port is None and new.port is None))
        if not same:
            for name in [h for h in redirected.headers if h.lower() in _SECRET_HEADERS]:
                del redirected.headers[name]
        return redirected


def open_url(req: urllib.request.Request, timeout: float):
    """urlopen for requests that may carry a key or token."""
    return urllib.request.build_opener(_KeepSecretsHome).open(req, timeout=timeout)  # nosec B310 - callers choose the URL


def http_json(url: str, payload=None, timeout: int = 45, retries: int = 4, headers: dict | None = None):
    """GET (or POST when payload is given) a JSON endpoint. Returns None on 404."""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=body, headers=hdrs, method="POST" if body is not None else "GET")
            with open_url(req, timeout) as resp:  # callers pass https API URLs, or the operator's own DTRACK_URL
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            last_err = e
            if e.code in (408, 429, 500, 502, 503, 504) and attempt < retries - 1:
                retry_after = e.headers.get("Retry-After") if e.headers else None
                time.sleep(float(retry_after) if retry_after and retry_after.isdigit() else 1.5 * (attempt + 1))
                continue
            raise HttpError(f"{url.split('?')[0]} -> HTTP {e.code}") from e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last_err = e
            if attempt < retries - 1:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise HttpError(f"{url.split('?')[0]} -> {e}") from e
    raise HttpError(str(last_err))


def _cache_path(namespace: str, key: str) -> Path:
    h = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return CACHE_DIR / namespace / h[:2] / f"{h}.json"


def cache_get(namespace: str, key: str, ttl_seconds: int):
    p = _cache_path(namespace, key)
    try:
        if time.time() - p.stat().st_mtime > ttl_seconds:
            return None
        return json.loads(p.read_text("utf-8"))
    except (OSError, ValueError):
        return None


def cache_put(namespace: str, key: str, value) -> None:
    p = _cache_path(namespace, key)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(value), "utf-8")
        os.replace(tmp, p)
    except OSError:
        pass


def version_key(v: str):
    """Loose, ecosystem-agnostic version ordering (good enough to pick the nearest fix)."""
    v = (v or "").strip().lstrip("vV")
    key = []
    for part in re.split(r"[.\-+_]", v):
        if not part:
            continue
        m = re.match(r"^(\d+)(.*)$", part)
        if m:
            key.append((1, int(m.group(1)), m.group(2)))
        else:
            key.append((0, 0, part.lower()))
    key.append((0.5, 0, ""))  # a release sorts after its pre-releases
    return key


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if not c:
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    while a or b:
        na = re.match(r"^[^\d]*", a).group(0)
        nb = re.match(r"^[^\d]*", b).group(0)
        for i in range(max(len(na), len(nb))):
            ca, cb = (na[i] if i < len(na) else ""), (nb[i] if i < len(nb) else "")
            oa, ob = _dpkg_order(ca), _dpkg_order(cb)
            if oa != ob:
                return -1 if oa < ob else 1
        a, b = a[len(na):], b[len(nb):]
        da = re.match(r"^\d*", a).group(0)
        db = re.match(r"^\d*", b).group(0)
        ia, ib = int(da or 0), int(db or 0)
        if ia != ib:
            return -1 if ia < ib else 1
        a, b = a[len(da):], b[len(db):]
    return 0


def deb_compare(x: str, y: str) -> int:
    """dpkg version comparison (epoch:upstream-revision, '~' sorts before everything). Good enough for apk/rpm too."""
    def split(v):
        e, _, rest = v.partition(":") if re.match(r"^\d+:", v) else ("0", "", v)
        up, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(e), up, rev
    ex, ux, rx = split(x)
    ey, uy, ry = split(y)
    if ex != ey:
        return -1 if ex < ey else 1
    return _dpkg_part(ux, uy) or _dpkg_part(rx, ry)


def os_version_key(v: str):
    from functools import cmp_to_key
    return cmp_to_key(deb_compare)(v)


def read_text(path) -> str:
    """Read a text file from a scanned repository, honouring a UTF-16 or UTF-8 byte-order mark.
    Windows tools (e.g. `pip freeze > requirements.txt` in PowerShell) often write UTF-16."""
    with open(path, "rb") as fh:
        data = fh.read()
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return data.decode(encoding, errors="replace").replace("\r\n", "\n").replace("\r", "\n")
