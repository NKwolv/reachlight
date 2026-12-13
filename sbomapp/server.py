"""Local web server: JSON API + single-page UI. Binds to 127.0.0.1 by default."""
from __future__ import annotations

import json
import mimetypes
import os
import re
import socket
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, ai_agent
from .clone import CloneError, normalize_repo_url
from . import changes, monitor, overrides
from .exports import to_spdx, to_summary_html
from .pipeline import run_scan
from .recheck import sync_bom
from .util import DATA_DIR

STATIC = Path(__file__).resolve().parent / "static"
SCANS = DATA_DIR / "scans"
_jobs: dict[str, dict] = {}
_lock = threading.Lock()
_slots = threading.Semaphore(2)


def _save_meta(job):
    d = SCANS / job["id"]
    d.mkdir(parents=True, exist_ok=True)
    meta = {k: job.get(k) for k in ("id", "repo", "ref", "status", "stage", "progress", "created", "finished", "error", "summary",
                                    "commit", "kind", "image", "last_checked", "alert_count", "checking")}
    meta["checking"] = False
    (d / "meta.json").write_text(json.dumps(meta), "utf-8")
    (d / "log.json").write_text(json.dumps(job["log"]), "utf-8")


def _load_history():
    if not SCANS.exists():
        return
    for d in SCANS.iterdir():
        try:
            meta = json.loads((d / "meta.json").read_text("utf-8"))
            if meta.get("status") in ("queued", "running"):
                meta["status"], meta["error"] = "failed", "Interrupted (server restarted)"
            meta["log"] = json.loads((d / "log.json").read_text("utf-8")) if (d / "log.json").exists() else []
            _jobs[meta["id"]] = meta
        except (OSError, ValueError, KeyError):
            continue


def _load_report(jid):
    return overrides.apply(json.loads((SCANS / jid / "report.json").read_text("utf-8")))


def _report_with_changes(job):
    """The stored report with overrides applied and findings marked against the previous check."""
    report = _load_report(job["id"])
    with _lock:
        prev = changes.previous_job(list(_jobs.values()), job)
    old = None
    if prev:
        try:
            old = _load_report(prev["id"])
        except (OSError, ValueError):
            prev = None  # the earlier report is missing or damaged: show no comparison
    report["changes"] = changes.compare(report, old, prev)
    return report


def _recheck(job):
    job["checking"] = True
    d = SCANS / job["id"]
    try:
        report = json.loads((d / "report.json").read_text("utf-8"))
        alerts = monitor.recheck(report, lambda m: job["log"].append({"t": round(time.time() - job["created"], 1), "msg": "[monitor] " + m}))
        (d / "report.json").write_text(json.dumps(report), "utf-8")
        bf = d / "sbom.cdx.json"
        if bf.exists():
            bf.write_text(json.dumps(sync_bom(json.loads(bf.read_text("utf-8")), report), indent=2), "utf-8")
        af = d / "alerts.json"
        old = json.loads(af.read_text("utf-8")) if af.exists() else []
        af.write_text(json.dumps(old + alerts), "utf-8")
        job.update(summary=report["summary"], last_checked=report["last_checked"], alert_count=len(old) + len(alerts))
    except Exception as e:  # monitoring must never take the server down
        job["log"].append({"t": round(time.time() - job["created"], 1), "msg": f"[monitor] ERROR: {type(e).__name__}: {e}"})
    finally:
        job["checking"] = False
        _save_meta(job)


def _monitor_loop():
    while True:
        time.sleep(600)
        for job in list(_jobs.values()):
            if job.get("status") == "done" and not job.get("checking") and monitor.due(job.get("last_checked"), job.get("finished")):
                _recheck(job)


def _worker(job, token, options):
    def log(msg):
        job["log"].append({"t": round(time.time() - job["created"], 1), "msg": msg})

    def stage(name, pct):
        job["stage"], job["progress"] = name, pct

    with _slots:
        job["status"] = "running"
        try:
            if job.get("kind") == "image":
                report, bom = run_scan(None, None, token, options, log, stage, image=job["image"])
            else:
                report, bom = run_scan(job["repo"], job["ref"], token, options, log, stage)
            d = SCANS / job["id"]
            d.mkdir(parents=True, exist_ok=True)
            report["id"] = job["id"]
            (d / "report.json").write_text(json.dumps(report), "utf-8")
            (d / "sbom.cdx.json").write_text(json.dumps(bom, indent=2), "utf-8")
            job.update(status="done", summary=report["summary"], commit=report["commit"], repo=report["repo"],
                       last_checked=None, alert_count=0)
            if monitor.dtrack_configured():
                monitor.push_to_dependency_track(bom, report["repo_name"], (report.get("commit") or "")[:12], log)
        except CloneError as e:
            job.update(status="failed", error=str(e))
            log(f"ERROR: {e}")
        except Exception as e:  # surface anything unexpected to the UI
            job.update(status="failed", error=f"{type(e).__name__}: {e}")
            log("ERROR: " + traceback.format_exc(limit=6))
        finally:
            job["finished"] = time.time()
            _save_meta(job)


class Handler(BaseHTTPRequestHandler):
    server_version = f"reachlight/{__version__}"

    def log_message(self, fmt, *args):
        pass

    # --- helpers
    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0].strip("[]").lower()
        return host in self.server.allowed_hosts

    def _send(self, code, body, ctype="application/json", extra=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _err(self, code, msg):
        self._send(code, {"error": msg})

    # --- routes
    def do_GET(self):
        if not self._host_ok():
            return self._err(403, "bad host")
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self._static("index.html")
        if path.startswith("/static/"):
            return self._static(path[len("/static/"):])
        if path == "/api/info":
            ok, why = ai_agent.available()
            return self._send(200, {"version": __version__, "ai_available": ok, "ai_detail": why, "ai_model": ai_agent.MODEL,
                                    "monitor_hours": monitor.monitor_interval_hours(), "dtrack": monitor.dtrack_configured()})
        if path == "/api/scans":
            with _lock:
                items = sorted(_jobs.values(), key=lambda j: -j["created"])
                return self._send(200, [{k: j.get(k) for k in ("id", "repo", "ref", "status", "stage", "progress", "created",
                                                               "finished", "error", "summary", "commit", "kind")} for j in items])
        m = re.fullmatch(r"/api/scans/([0-9a-f]{32})(/report|/sbom|/spdx|/log|/alerts|/summary)?", path)
        if m:
            job = _jobs.get(m.group(1))
            if not job:
                return self._err(404, "check not found")
            sub = m.group(2)
            if sub is None or sub == "/log":
                return self._send(200, {k: job.get(k) for k in ("id", "repo", "ref", "status", "stage", "progress", "created",
                                                                 "finished", "error", "summary", "commit", "log", "kind", "image",
                                                                 "last_checked", "alert_count", "checking")})
            if sub == "/alerts":
                af = SCANS / job["id"] / "alerts.json"
                return self._send(200, json.loads(af.read_text("utf-8")) if af.exists() else [])
            if sub == "/summary":
                if not (SCANS / job["id"] / "report.json").exists():
                    return self._err(404, "not ready")
                safe = re.sub(r"[^\w.-]", "_", job["repo"].rstrip("/").split("/")[-1])
                return self._send(200, to_summary_html(_report_with_changes(job)).encode("utf-8"), "text/html; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{safe}-{(job.get("commit") or "")[:8]}-summary.html"'})
            if sub == "/spdx":
                rf = SCANS / job["id"] / "report.json"
                if not rf.exists():
                    return self._err(404, "not ready")
                safe = re.sub(r"[^\w.-]", "_", job["repo"].rstrip("/").split("/")[-1])
                return self._send(200, json.dumps(to_spdx(overrides.apply(json.loads(rf.read_text("utf-8")))), indent=2).encode(), "application/json",
                                  {"Content-Disposition": f'attachment; filename="{safe}-{(job.get("commit") or "")[:8]}.spdx.json"'})
            fname = "report.json" if sub == "/report" else "sbom.cdx.json"
            f = SCANS / job["id"] / fname
            if not f.exists():
                return self._err(404, "not ready")
            extra = {}
            if sub == "/sbom":
                safe = re.sub(r"[^\w.-]", "_", job["repo"].rstrip("/").split("/")[-1])
                extra["Content-Disposition"] = f'attachment; filename="{safe}-{(job.get("commit") or "")[:8]}.cdx.json"'
            if sub == "/report":
                return self._send(200, _report_with_changes(job), "application/json", extra)
            report = overrides.apply(json.loads((f.parent / "report.json").read_text("utf-8")))
            bom = overrides.apply_to_bom(json.loads(f.read_text("utf-8")), report)
            return self._send(200, json.dumps(bom, indent=2).encode(), "application/json", extra)
        self._err(404, "not found")

    def do_POST(self):
        if not self._host_ok():
            return self._err(403, "bad host")
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._err(415, "expected application/json")
        rm = re.fullmatch(r"/api/scans/([0-9a-f]{32})/recheck", self.path)
        if rm:
            job = _jobs.get(rm.group(1))
            if not job or job["status"] != "done":
                return self._err(404, "no finished check with that id")
            if job.get("checking"):
                return self._err(409, "already checking")
            threading.Thread(target=_recheck, args=(job,), daemon=True).start()
            return self._send(202, {"id": job["id"], "checking": True})
        om = re.fullmatch(r"/api/scans/([0-9a-f]{32})/override", self.path)
        if om:
            return self._override(om.group(1))
        if self.path != "/api/scans":
            return self._err(404, "not found")
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 65536)) or b"{}")
            image = (body.get("image") or "").strip() or None
            if image:
                from .container import parse_ref
                parse_ref(image)
                repo = image
            else:
                repo = normalize_repo_url(body.get("repo", ""))
        except Exception as e:  # validation errors -> 400
            return self._err(400, str(e))
        ref = (body.get("ref") or "").strip() or None
        if ref and not re.fullmatch(r"[\w./\-]{1,200}", ref):
            return self._err(400, "Invalid branch/tag/commit")
        options = {
            "include_dev": bool(body.get("include_dev")),
            "license_lookup": body.get("license_lookup", True) is not False,
            "exclude_unknown_license": bool(body.get("exclude_unknown_license")),
            "build_tools": bool(body.get("build_tools")),
            "network_identify": body.get("network_identify", True) is not False,
            "nvd_lookup": body.get("nvd_lookup", True) is not False,
            "ai_agent": bool(body.get("ai_agent")),
            "ai_max_findings": max(1, min(int(body.get("ai_max_findings") or 10), 50)),
            "ai_effort": body.get("ai_effort") if body.get("ai_effort") in ("low", "medium", "high", "xhigh") else "high",
        }
        jid = uuid.uuid4().hex
        job = {"id": jid, "repo": repo, "ref": None if image else ref, "status": "queued", "stage": "queued", "progress": 0,
               "created": time.time(), "finished": None, "error": None, "summary": None, "commit": None, "log": [],
               "kind": "image" if image else "git", "image": image}
        with _lock:
            _jobs[jid] = job
        token = (body.get("token") or "").strip() or None  # used for the clone only; never stored
        threading.Thread(target=_worker, args=(job, token, options), daemon=True).start()
        self._send(202, {"id": jid})

    def do_DELETE(self):
        if not self._host_ok():
            return self._err(403, "bad host")
        m = re.fullmatch(r"/api/scans/([0-9a-f]{32})", self.path)
        if not m or m.group(1) not in _jobs:
            return self._err(404, "not found")
        job = _jobs[m.group(1)]
        if job["status"] in ("queued", "running"):
            return self._err(409, "check is still running")
        with _lock:
            _jobs.pop(job["id"], None)
        d = SCANS / job["id"]
        for f in d.glob("*"):
            f.unlink(missing_ok=True)
        try:
            d.rmdir()
        except OSError:
            pass
        self._send(200, {"deleted": job["id"]})

    def _override(self, jid):
        job = _jobs.get(jid)
        rf = SCANS / jid / "report.json"
        if not job or not rf.exists():
            return self._err(404, "no finished check with that id")
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 65536)) or b"{}")
            text = {k: str(body.get(k) or "") for k in ("component", "advisory", "severity", "reason", "author", "expires")}
            report = json.loads(rf.read_text("utf-8"))
            if body.get("remove"):
                overrides.remove_override(report, text["component"], text["advisory"], text["author"])
            else:
                overrides.set_override(report, text["component"], text["advisory"], text["severity"], text["reason"],
                                       text["author"], text["expires"])
        except (ValueError, KeyError, AttributeError) as e:
            return self._err(400, str(e))
        job["summary"] = overrides.apply(report)["summary"]
        _save_meta(job)
        self._send(200, {"ok": True})

    def _static(self, name):
        f = (STATIC / name).resolve()
        if not str(f).startswith(str(STATIC)) or not f.is_file():
            return self._err(404, "not found")
        ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype.endswith("javascript"):
            ctype += "; charset=utf-8"
        self._send(200, f.read_bytes(), ctype)


class Server(ThreadingHTTPServer):
    """Refuse to start on a port that is already served. On Windows, the default SO_REUSEADDR lets a
    second process bind the same port and requests keep going to the older one."""
    allow_reuse_address = os.name != "nt"  # elsewhere it only permits a quick restart

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def serve(host="127.0.0.1", port=8765):
    SCANS.mkdir(parents=True, exist_ok=True)
    _load_history()
    if monitor.monitor_interval_hours() > 0:
        threading.Thread(target=_monitor_loop, daemon=True).start()
    try:
        httpd = Server((host, port), Handler)
    except OSError as e:
        raise SystemExit(f"Cannot start on port {port}: {e.strerror or e}. Is Reachlight already running? "
                         "Stop it, or choose another port with --port.")
    httpd.allowed_hosts = {"localhost", "127.0.0.1", "::1", "reachlight.localhost", host.lower()}
    print(f"Reachlight {__version__} running at http://{'localhost' if host in ('127.0.0.1', '0.0.0.0') else host}:{port}")  # nosec B104 - only formats the printed URL; default bind is 127.0.0.1
    ok, why = ai_agent.available()
    print(f"AI reachability agent: {'available - ' + why if ok else 'disabled - ' + why}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
