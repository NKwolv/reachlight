"""Pull-request checks: judge only what a change introduces, and write the comment for it."""
from __future__ import annotations

from . import changes
from .policy import evaluate

MARKER = "<!-- reachlight-pr -->"
_LABEL = {"P1": "Act now", "P2": "Plan next", "P3": "Backlog", "P4": "Low"}


def _secret_key(s):
    return (s["kind"], s["file"])


def _ai_key(r):
    return (r["title"], r["file"])


def only_new(report: dict, baseline: dict) -> dict:
    """A copy of `report` holding just the findings, secrets and AI risks that `baseline` doesn't have."""
    changes.compare(report, baseline)
    secrets_before = {}
    for s in baseline.get("secrets") or []:
        secrets_before[_secret_key(s)] = secrets_before.get(_secret_key(s), 0) + 1
    new_secrets = []
    for s in report.get("secrets") or []:  # counted per file, so moved lines don't look new
        if secrets_before.get(_secret_key(s), 0) > 0:
            secrets_before[_secret_key(s)] -= 1
        else:
            new_secrets.append(s)
    old_risks = {_ai_key(r) for r in (baseline.get("aibom") or {}).get("risks", [])}
    ai = dict(report.get("aibom") or {})
    ai["risks"] = [r for r in ai.get("risks", []) if _ai_key(r) not in old_risks]
    old_flags = {(c["name"], fl["type"]) for c in baseline.get("components", []) for fl in c.get("flags") or []}
    old_excluded = {(e["name"], e["reason"]) for e in baseline.get("excluded", [])}
    return {**report, "findings": [f for f in report["findings"] if f["change"] == "new"], "secrets": new_secrets, "aibom": ai,
            "components": [{**c, "flags": [fl for fl in c.get("flags") or [] if (c["name"], fl["type"]) not in old_flags]}
                           for c in report.get("components", [])],
            "excluded": [e for e in report.get("excluded", []) if (e["name"], e["reason"]) not in old_excluded]}


def check(report: dict, baseline: dict, policy: dict) -> tuple[dict, str]:
    """(verdict, markdown comment) for the new things only."""
    new = only_new(report, baseline)
    verdict = evaluate(new, policy)
    return verdict, comment(report, new, verdict)


def _cell(v):
    """Text from a scanned project must not break the table or mention people."""
    return str(v if v is not None else "-").replace("|", "\\|").replace("\n", " ").replace("@", "@\u200b").replace("<", "&lt;")


def comment(report: dict, new: dict, verdict: dict) -> str:
    fixed = (report.get("changes") or {}).get("fixed", [])
    findings, secrets, risks = new["findings"], new.get("secrets") or [], (new.get("aibom") or {}).get("risks", [])
    head = "✅ No new risks that block this change" if verdict["passed"] else f"❌ This change adds {len(verdict['violations'])} blocking issue(s)"
    lines = [MARKER, f"### Reachlight: {head}", "",
             f"**{len(findings)}** new vulnerabilities · **{len(fixed)}** fixed · **{len(secrets)}** new secrets · **{len(risks)}** new AI risks"]
    if verdict["violations"]:
        lines += ["", "| Blocking | Package or file | Why | Fix |", "|---|---|---|---|"]
        lines += [f"| {_cell(v['id'])} | {_cell(v['package'])} {_cell(v.get('version') or '')} | {_cell(', '.join(v['reasons']))} | "
                  f"{_cell(v.get('fix'))} |" for v in verdict["violations"][:30]]
    if findings:
        lines += ["", "<details><summary>New vulnerabilities</summary>", "", "| Priority | ID | Package | Fix |", "|---|---|---|---|"]
        lines += [f"| {_LABEL.get(f['priority'], f['priority'])} | {_cell(f['id'])} | {_cell(f['component_name'])} "
                  f"{_cell(f.get('component_version'))} | {_cell(f.get('recommended_version'))} |" for f in findings[:30]]
        lines += ["", "</details>"]
    if secrets:
        lines += ["", "**Possible secrets** (rotate them; deleting the line isn't enough):"]
        lines += [f"- {_cell(s['kind'])} in `{s['file'].replace('`', '')}` line {s['line']}" for s in secrets[:15]]
    return "\n".join(lines) + "\n"
