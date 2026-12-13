"""Send alerts to Slack, Microsoft Teams and email.

Configuration is read from environment variables only, so webhook URLs and passwords are never stored by the app
or shown in the UI:
  REACHLIGHT_SLACK_WEBHOOK, REACHLIGHT_TEAMS_WEBHOOK
  REACHLIGHT_SMTP_HOST, REACHLIGHT_SMTP_PORT (587), REACHLIGHT_SMTP_USER, REACHLIGHT_SMTP_PASSWORD,
  REACHLIGHT_ALERT_FROM, REACHLIGHT_ALERT_TO (comma separated)
  REACHLIGHT_URL  address of this server, to include a link
"""
from __future__ import annotations

import json
import os
import smtplib
import ssl
import urllib.request
from email.message import EmailMessage

from .util import USER_AGENT

MAX_LINES = 15
_WORDS = {"new_vulnerability": "New vulnerability", "now_known_exploited": "Now exploited in the wild", "epss_increase": "Attack likelihood up",
          "severity_changed": "Severity changed", "fix_changed": "Fix changed", "withdrawn": "Withdrawn"}


def channels() -> dict:
    env = os.environ
    return {"slack": bool(env.get("REACHLIGHT_SLACK_WEBHOOK")), "teams": bool(env.get("REACHLIGHT_TEAMS_WEBHOOK")),
            "email": bool(env.get("REACHLIGHT_SMTP_HOST") and env.get("REACHLIGHT_ALERT_TO") and env.get("REACHLIGHT_ALERT_FROM"))}


def _plain(text) -> str:
    """Package names come from scanned projects: stop them forming links or mentions."""
    return str(text).replace("<", "‹").replace(">", "›").replace("@", "(at)").replace("\n", " ")[:200]


def message(project: str, alerts: list, scan_id: str | None = None) -> tuple[str, str]:
    title = f"Reachlight: {len(alerts)} change(s) in {_plain(project)}"
    lines = [f"- {_WORDS.get(a['type'], a['type'])}: {_plain(a['id'])} in {_plain(a['package'])} ({_plain(a.get('detail', ''))})"
             for a in alerts[:MAX_LINES]]
    if len(alerts) > MAX_LINES:
        lines.append(f"- and {len(alerts) - MAX_LINES} more")
    base = os.environ.get("REACHLIGHT_URL", "").rstrip("/")
    if base and scan_id:
        lines.append(f"{base}/#/scan/{scan_id}")
    return title, "\n".join(lines)


def _post(url: str, payload: dict):
    if not url.startswith("https://"):
        raise ValueError("webhook URL must start with https://")
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310 - https checked above
        resp.read(1000)


def _email(title: str, body: str):
    env = os.environ
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = title, env["REACHLIGHT_ALERT_FROM"], env["REACHLIGHT_ALERT_TO"]
    msg.set_content(body)
    port = int(env.get("REACHLIGHT_SMTP_PORT") or 587)
    context = ssl.create_default_context()
    server = smtplib.SMTP_SSL(env["REACHLIGHT_SMTP_HOST"], port, timeout=30, context=context) if port == 465 \
        else smtplib.SMTP(env["REACHLIGHT_SMTP_HOST"], port, timeout=30)
    with server as s:
        if port != 465:
            s.starttls(context=context)  # never send a password in clear text
        if env.get("REACHLIGHT_SMTP_USER"):
            s.login(env["REACHLIGHT_SMTP_USER"], env.get("REACHLIGHT_SMTP_PASSWORD", ""))
        s.send_message(msg)


def send(title: str, body: str, log=lambda m: None) -> dict:
    """Send to every configured channel. Returns {channel: "sent" | error}. Errors never include the URL or password."""
    env, result = os.environ, {}
    senders = {"slack": lambda: _post(env["REACHLIGHT_SLACK_WEBHOOK"], {"text": f"*{title}*\n{body}"}),
               "teams": lambda: _post(env["REACHLIGHT_TEAMS_WEBHOOK"], {
                   "type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
                       "type": "AdaptiveCard", "version": "1.4", "body": [
                           {"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True},
                           {"type": "TextBlock", "text": body.replace("\n", "\n\n"), "wrap": True}]}}]}),
               "email": lambda: _email(title, body)}
    for name, on in channels().items():
        if not on:
            continue
        try:
            senders[name]()
            result[name] = "sent"
        except Exception as e:  # an alert channel must never break a check
            result[name] = f"failed ({type(e).__name__})"
        log(f"Alert to {name}: {result[name]}")
    return result


def notify(project: str, alerts: list, scan_id: str | None = None, log=lambda m: None) -> dict:
    if not alerts or not any(channels().values()):
        return {}
    return send(*message(project, alerts, scan_id), log=log)


def new_urgent(report: dict) -> list:
    """Alerts for a fresh check: urgent findings that the previous check of this project didn't have."""
    return [{"type": "new_vulnerability", "id": f["id"], "package": f["component_name"], "detail": "act now"}
            for f in report["findings"] if f.get("change") == "new" and f.get("priority") == "P1"]
