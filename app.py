"""Reachlight - OSS SBOM, CVE, EPSS and reachability scanner. Start the local web app.

    python app.py                 # http://localhost:8765
    python app.py --port 9000 --no-browser
"""
import argparse
import threading
import webbrowser

from sbomapp.server import serve

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="OSS-only CycloneDX SBOM scanner with CVE, EPSS and reachability analysis")
    ap.add_argument("--host", default="127.0.0.1", help="interface to bind (default 127.0.0.1, local only)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    if not a.no_browser:
        opener = threading.Timer(1.0, lambda: webbrowser.open(f"http://localhost:{a.port}"))
        opener.daemon = True  # don't open a browser if the server fails to start
        opener.start()
    serve(a.host, a.port)
