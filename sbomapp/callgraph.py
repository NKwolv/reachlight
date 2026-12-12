"""Function-level reachability refinements on top of the import/symbol heuristics.

Python  - parses first-party code with `ast` and resolves every call through the file's imports and aliases
          (`from yaml import load as L; L(x)` -> yaml.load), so a vulnerable symbol counts only when it is
          actually called. Regex matches that the parser can't confirm are downgraded.
Go      - if `govulncheck` is installed, runs it (official Go call-graph analysis) and uses its verdicts:
          called vulnerable function -> reachable with the call stack as evidence; vulnerable module present but
          function never called -> not reachable.
Other languages keep the heuristic result (and the optional AI agent).
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess

from .reachability import NONPROD_RE, files_importing, python_import_names


# ----------------------------------------------------------------------------- Python
class _CallCollector(ast.NodeVisitor):
    def __init__(self):
        self.alias: dict[str, str] = {}
        self.calls: list[tuple[str, int]] = []

    def visit_Import(self, node):
        for a in node.names:
            if a.asname:
                self.alias[a.asname] = a.name          # import a.b as c  -> c = a.b
            else:
                top = a.name.split(".")[0]
                self.alias[top] = top                  # import a.b       -> a = a

    def visit_ImportFrom(self, node):
        if node.level or not node.module:
            return
        for a in node.names:
            if a.name != "*":
                self.alias[a.asname or a.name] = f"{node.module}.{a.name}"

    def _qual(self, expr):
        parts = []
        while isinstance(expr, ast.Attribute):
            parts.append(expr.attr)
            expr = expr.value
        if isinstance(expr, ast.Call):  # e.g. yaml.Loader().load -> treat the inner call's target as the base
            inner = self._qual(expr.func)
            return f"{inner}.{'.'.join(reversed(parts))}" if inner and parts else inner
        if not isinstance(expr, ast.Name):
            return None
        base = self.alias.get(expr.id)
        if base is None:
            return None
        return ".".join([base, *reversed(parts)])

    def visit_Call(self, node):
        q = self._qual(node.func)
        if q:
            self.calls.append((q, node.lineno))
        self.generic_visit(node)


def _python_calls(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        tree = ast.parse(src)
    except (SyntaxError, ValueError, OSError):
        return None, None
    col = _CallCollector()
    # imports first (anywhere in the file), then calls
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            col.visit_Import(node)
        elif isinstance(node, ast.ImportFrom):
            col.visit_ImportFrom(node)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            q = col._qual(node.func)
            if q:
                col.calls.append((q, node.lineno))
    return col.calls, src.splitlines()


def _sym_matches(call: str, sym: str, modules: list[str]) -> bool:
    sym = sym.replace("()", "").replace("#", ".").replace("::", ".")
    if call == sym or call.endswith("." + sym):
        return True
    # advisory says `load` / `Loader.load`: accept module-qualified calls ending in that name
    last = sym.split(".")[-1]
    return call.split(".")[-1] == last and any(call == m or call.startswith(m + ".") for m in modules) and len(sym.split(".")) == 1


def refine_python(root, index, components, findings_by_comp, log):
    changed = 0
    for key, fs in findings_by_comp.items():
        c = components[key]
        if c.ecosystem != "PyPI":
            continue
        targets = [f for f in fs if f.get("symbols") and (f.get("reachability") or {}).get("state") in ("imported", "reachable")
                   and (f.get("reachability") or {}).get("method") != "ai-agent"]
        if not targets:
            continue
        files = sorted(files_importing(index, c))
        modules = python_import_names(c.name)
        parsed = {rel: _python_calls(os.path.join(root, rel)) for rel in files if rel.endswith(".py")}
        if not parsed or any(v[0] is None for v in parsed.values()):
            continue  # unparsable file: keep the heuristic verdict
        for f in targets:
            r = dict(f["reachability"])
            evidence = []
            for rel, (calls, lines) in parsed.items():
                for call, line in calls:
                    if any(_sym_matches(call, s["symbol"], modules) for s in f["symbols"]):
                        evidence.append({"file": rel, "line": line, "code": lines[line - 1].strip()[:200], "symbol": call,
                                         "source": "python-ast"})
            structured = any(s["source"] == "osv" for s in f["symbols"])
            prod = [e for e in evidence if not NONPROD_RE.search(e["file"])]
            if evidence:
                r.update(state="reachable", confidence="high", method="python-ast", evidence=evidence[:6],
                         test_only=not prod,
                         reason=f"Call to {evidence[0]['symbol']} resolved from imports at {evidence[0]['file']}:{evidence[0]['line']}")
            elif r.get("state") == "reachable" or structured:
                r.update(state="not_reachable" if structured else "imported", confidence="medium", method="python-ast",
                         evidence=[], reason="Package is imported, but no call to the vulnerable function(s) "
                         + ", ".join(s["symbol"] for s in f["symbols"][:4]) + " was found when resolving calls in "
                         + f"{len(parsed)} file(s)" + ("" if structured else " (symbols taken from advisory text)"))
            else:
                continue
            f["reachability"] = r
            changed += 1
    if changed:
        log(f"Python call resolution refined {changed} finding(s)")


# ----------------------------------------------------------------------------- Go (govulncheck)
def refine_go(root, components, findings_by_comp, log):
    exe = shutil.which("govulncheck")
    go_keys = [k for k, c in components.items() if c.ecosystem == "Go" and k in findings_by_comp]
    if not exe or not go_keys:
        return
    mods = [d for d, _, files in os.walk(root) if "go.mod" in files and "vendor" not in d.split(os.sep)]
    env = os.environ.copy()
    env.update({"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOWORK": "off"})
    called: dict[str, list] = {}   # osv id -> trace frames
    seen: set[str] = set()         # osv ids govulncheck evaluated
    for d in mods:
        try:
            p = subprocess.run([exe, "-json", "./..."], cwd=d, capture_output=True, text=True, timeout=900, env=env,
                               encoding="utf-8", errors="replace")
        except (OSError, subprocess.TimeoutExpired) as e:
            log(f"  warning: govulncheck failed in {os.path.relpath(d, root)}: {e}")
            continue
        dec, i, text = json.JSONDecoder(), 0, p.stdout
        while i < len(text):
            while i < len(text) and text[i].isspace():
                i += 1
            if i >= len(text):
                break
            try:
                obj, i = dec.raw_decode(text, i)
            except ValueError:
                break
            fnd = obj.get("finding")
            if not fnd:
                continue
            seen.add(fnd["osv"])
            trace = fnd.get("trace") or []
            if trace and trace[0].get("function"):
                called.setdefault(fnd["osv"], trace)
    if not seen:
        log("  govulncheck produced no results (build errors?); keeping heuristic Go verdicts")
        return
    n = 0
    for k in go_keys:
        for f in findings_by_comp[k]:
            ids = set(f.get("osv_ids", [])) | set(f.get("aliases", []))
            hit = next((i for i in ids if i in called), None)
            r = dict(f.get("reachability") or {})
            if hit:
                ev = []
                for fr in called[hit][:6]:
                    pos = fr.get("position") or {}
                    fn = ".".join(x for x in (fr.get("package"), fr.get("receiver"), fr.get("function")) if x)
                    ev.append({"file": os.path.relpath(pos.get("filename", ""), root) if pos.get("filename") else fr.get("module", ""),
                               "line": pos.get("line", 0), "code": fn, "symbol": fn, "source": "govulncheck"})
                r.update(state="reachable", confidence="high", method="govulncheck", evidence=ev,
                         reason=f"govulncheck call graph: first-party code calls {ev[0]['code'] if ev else 'a vulnerable function'}")
            elif ids & seen:
                r.update(state="not_reachable", confidence="high", method="govulncheck", evidence=[],
                         reason="govulncheck call graph: the vulnerable module is used, but none of its vulnerable functions are called")
            else:
                continue
            f["reachability"] = r
            n += 1
    log(f"govulncheck refined {n} Go finding(s)")


def refine_reachability(root, index, components, findings_by_comp, log, use_tools=True):
    refine_python(root, index, components, findings_by_comp, log)
    if use_tools:
        refine_go(root, components, findings_by_comp, log)
