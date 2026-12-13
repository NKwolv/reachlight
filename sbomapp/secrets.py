"""Find credentials committed to a scanned project.

The secret itself is never stored, returned or hashed: a result is its kind, file, line and, for tokens with a
public prefix, those first characters. Only the checked-out files are read, not git history.
"""
from __future__ import annotations

import os
import re

from .util import read_text

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "site-packages", "__pycache__", "vendor", "third_party", "dist"}
SKIP_EXT = (".lock", ".min.js", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".jar", ".war", ".class",
            ".pyc", ".dll", ".so", ".exe", ".bin", ".pkl", ".joblib", ".h5", ".onnx", ".pt", ".task", ".ipynb_checkpoints", ".csv")
MAX_BYTES = 1_000_000
MAX_LINE = 2000
MAX_FILES = 30_000
TEST_PATH = re.compile(r"(^|/)(tests?|spec|fixtures?|examples?|samples?|docs?)(/|$)|_test\.|\.test\.|\.spec\.", re.I)

# (kind, confidence, pattern, length of the public prefix that may be shown)
TOKENS = [
    ("AWS access key ID", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 4),
    ("GitHub token", "high", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{60,255}\b"), 4),
    ("Slack token", "high", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,200}\b"), 5),
    ("Slack webhook URL", "high", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,20}/B[A-Z0-9]{6,20}/[A-Za-z0-9]{20,40}"), 0),
    ("Google API key", "high", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 4),
    ("Anthropic API key", "high", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{32,200}\b"), 7),
    ("OpenAI API key", "high", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,200}\b"), 3),
    ("Stripe live key", "high", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,200}\b"), 8),
    ("Private key", "high", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), 0),
    ("Database URL with password", "medium",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@'\"]{1,60}:(?P<value>[^\s@'\"]{4,100})@[^\s/'\"]+"), 0),
]
# name = "literal" in code, or name=value in configuration files
_NAME = r"(?:pass(?:word|wd)?|pwd|secret|api[_\-.]?key|access[_\-.]?token|auth[_\-.]?token|client[_\-.]?secret|private[_\-.]?key)"
QUOTED = re.compile(rf"""(?i)\b[\w.\-]{{0,40}}{_NAME}[\w.\-]{{0,20}}["']?\s*(?::=|=>|[:=])\s*(["'])(?P<value>[^"'\s]{{6,120}})\1""")
UNQUOTED = re.compile(rf"(?i)^\s*(?:export\s+)?[\w.\-]{{0,60}}{_NAME}\s*[=:]\s*(?P<value>[^\s\"'#;]{{6,120}})\s*$")
CONFIG_EXT = (".properties", ".env", ".ini", ".cfg", ".conf", ".yml", ".yaml", ".toml")
PLACEHOLDER = re.compile(
    r"(?i)^(?:\$\{.*|\{\{.*|<.*>|%.*%|\$[A-Z_]+|env[.:].*|process\.env.*|os\.environ.*|.*(?:example|changeme|change_me|placeholder|"
    r"dummy|sample|your[_\-]?|xxxx|\*\*\*\*|redacted|insert|todo).*|(?:none|null|true|false|password|secret|undefined))$")


def _value_is_real(value: str) -> bool:
    if PLACEHOLDER.match(value) or len(set(value)) < 4:
        return False
    # identifiers such as "password_field" or "txtPassword" are names, not credentials
    return not re.fullmatch(r"(?i)[a-z_\-.]*(?:pass|secret|key|token)[a-z_\-.]*", value)


def scan_text(rel: str, text: str) -> list[dict]:
    found, test = [], bool(TEST_PATH.search(rel))
    is_config = rel.lower().endswith(CONFIG_EXT) or os.path.basename(rel).startswith(".env")
    for number, line in enumerate(text.split("\n"), 1):
        if len(line) > MAX_LINE:
            continue
        hit = None
        for kind, confidence, pattern, prefix in TOKENS:
            m = pattern.search(line)
            if not m:
                continue
            value = m.groupdict().get("value")
            if value is not None and not _value_is_real(value):
                continue
            hit = (kind, confidence, m.group(0)[:prefix] + "…" if prefix else "")
            break
        if not hit:
            m = QUOTED.search(line) or (UNQUOTED.match(line) if is_config else None)
            if m and _value_is_real(m.group("value")):
                hit = ("Hard-coded password or secret", "medium", "")
        if hit:
            found.append({"kind": hit[0], "confidence": hit[1], "file": rel, "line": number, "preview": hit[2], "test_file": test})
    return found


def scan(root: str, log=lambda m: None) -> list[dict]:
    results, seen = [], 0
    real_root = os.path.realpath(root)
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = os.path.join(folder, name)
            if name.lower().endswith(SKIP_EXT) or os.path.islink(path) or not os.path.realpath(path).startswith(real_root + os.sep):
                continue
            seen += 1
            if seen > MAX_FILES:
                break
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                text = read_text(path)
            except (OSError, UnicodeError):
                continue
            if "\0" in text:
                continue
            results += scan_text(os.path.relpath(path, root).replace("\\", "/"), text)
    results.sort(key=lambda s: (s["test_file"], s["confidence"] != "high", s["file"], s["line"]))
    if results:
        log(f"Secrets: {len(results)} possible credential(s) committed in the files")
    return results[:500]


def counts(results: list[dict]) -> dict:
    live = [s for s in results if not s["test_file"]]
    return {"total": len(live), "high": sum(1 for s in live if s["confidence"] == "high"), "in_tests": len(results) - len(live)}
