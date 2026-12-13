"""Run with: python -m unittest discover -s tests"""
import base64
import json
import os
import shutil
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from sbomapp import fixpr, gate, notify, overrides, secrets, vex
from sbomapp.policy import load_policy

# assembled at run time so secret scanners don't flag this file
AWS = "AKIA" + "Q7B2M9XK4T1ZP8WD"
PASSWORD = "Sup3r" + "-Tr1cky-Pw"


def finding(n, **extra):
    return {"id": f"CVE-{n}", "aliases": [], "component": "PyPI|demo|1.0", "component_name": "demo", "component_version": "1.0",
            "ecosystem": "PyPI", "purl": "pkg:pypi/demo@1.0", "severity": "high", "priority": "P1", "risk": 80,
            "reachability": {"state": "imported", "confidence": "high"}, "recommended_version": "1.2", **extra}


def report(*findings, **extra):
    s = {"by_priority": {"P1": len(findings), "P2": 0, "P3": 0, "P4": 0}, "unique_vulns": len(findings), "kev": 0}
    return {"repo": "https://github.com/o/r", "repo_name": "r", "findings": [dict(f) for f in findings], "summary": s,
            "components": [{"key": "PyPI|demo|1.0", "name": "demo", "version": "1.0", "ecosystem": "PyPI", "purl": "pkg:pypi/demo@1.0",
                            "files": ["requirements.txt"]}], "excluded": [], "options": {}, **extra}


class Secrets(unittest.TestCase):
    def test_finds_real_values_and_never_returns_them(self):
        text = (f'aws = "{AWS}"\nspring.datasource.password={PASSWORD}\n'
                'password = "changeme"\nsecret = "${DB_SECRET}"\nconst passwordField = "passwordField"\n')
        found = secrets.scan_text("src/application.properties", text)
        self.assertEqual([(s["kind"], s["line"]) for s in found],
                         [("AWS access key ID", 1), ("Hard-coded password or secret", 2)])
        blob = json.dumps(found)
        self.assertNotIn(AWS, blob)
        self.assertNotIn(PASSWORD, blob)
        self.assertTrue(secrets.scan_text("tests/a.properties", text)[0]["test_file"])


class Vex(unittest.TestCase):
    def test_only_a_person_can_say_not_affected(self):
        rep = report(finding(1, reachability={"state": "not_reachable", "confidence": "high"}), finding(2))
        rep["findings"][1]["not_affected"] = {"justification": "code_not_reachable", "reason": "never called here", "author": "nk",
                                              "expires": "2030-01-01"}
        states = {v["id"]: v["analysis"]["state"] for v in vex.cyclonedx(rep)["vulnerabilities"]}
        self.assertEqual(states, {"CVE-1": "in_triage", "CVE-2": "not_affected"})
        doc = vex.openvex(rep)
        self.assertEqual([s["status"] for s in doc["statements"]], ["under_investigation", "not_affected"])
        self.assertEqual(doc["statements"][1]["justification"], "vulnerable_code_not_in_execute_path")


class Gate(unittest.TestCase):
    def test_only_new_problems_block_and_comment_is_safe(self):
        base = report(finding(1), secrets=[{"kind": "K", "file": "a.env", "line": 1, "test_file": False}])
        head = report(finding(1), finding(2, component_name="evil@team|x"),
                      secrets=[{"kind": "K", "file": "a.env", "line": 9, "test_file": False},
                               {"kind": "K", "file": "b.env", "line": 2, "test_file": False}])
        policy = load_policy(None)
        policy["fail_on"]["secrets"] = True
        verdict, text = gate.check(head, base, policy)
        self.assertEqual(sorted(v["id"] for v in verdict["violations"]), ["CVE-2", "SECRET"])
        self.assertIn(gate.MARKER, text)
        self.assertNotIn("evil@team|x", text)


class Alerts(unittest.TestCase):
    def test_sends_to_configured_channels_without_leaking_the_url(self):
        url = "https://hooks.example.invalid/services/abc"
        with mock.patch.dict(os.environ, {"REACHLIGHT_SLACK_WEBHOOK": url, "REACHLIGHT_TEAMS_WEBHOOK": "", "REACHLIGHT_SMTP_HOST": ""}), \
                mock.patch.object(notify, "_post", side_effect=OSError(url)) as post:
            logs = []
            result = notify.notify("p", [{"type": "new_vulnerability", "id": "<!channel>", "package": "a@b", "detail": "x"}], log=logs.append)
        self.assertEqual(result, {"slack": "failed (OSError)"})
        self.assertNotIn("hooks.example", " ".join(logs))
        self.assertNotIn("<!channel>", post.call_args.args[1]["text"])


class PullRequest(unittest.TestCase):
    def test_manifest_edits(self):
        self.assertEqual(fixpr.edit_requirements("# c\nDemo[x]==1.0  # pinned\nother==1.0\n", "demo", "1.2"),
                         "# c\nDemo[x]==1.2  # pinned\nother==1.0\n")
        pkg = '{\n  "dependencies": {\n    "demo": "^1.0.0",\n    "x": "1.0.0"\n  }\n}\n'
        self.assertEqual(fixpr.edit_package_json(pkg, "demo", "1.2.0"), pkg.replace("^1.0.0", "^1.2.0"))
        pom = ("<p><properties><d.version>1.0</d.version></properties><dependency><groupId>g</groupId>"
               "<artifactId>a</artifactId><version>${d.version}</version></dependency></p>")
        self.assertIn("<d.version>1.2</d.version>", fixpr.edit_pom(pom, "g:a", "1.2"))
        managed = "<dependency><groupId>g</groupId><artifactId>a</artifactId></dependency>"
        self.assertEqual(fixpr.edit_pom(managed, "g:a", "1.2"), managed)

    def test_plan_reads_only_and_open_needs_a_token(self):
        calls = []

        def api(method, path, token, body=None):
            calls.append((method, path))
            if path == "/repos/o/r":
                return {"default_branch": "main"}
            if "/git/ref/heads/" in path:
                return {"object": {"sha": "abc"}}
            if "/contents/" in path:
                return {"content": base64.b64encode(b"demo==1.0\r\n").decode()}
            if method == "GET":
                return {"tree": {"sha": "t"}}
            return {"sha": "n", "html_url": "https://github.com/o/r/pull/1"}

        plan = fixpr.plan(report(finding(1)), "PyPI|demo|1.0", "1.2", api=api)
        self.assertEqual((plan["files"], plan["changes"]["requirements.txt"]["new"]), (["requirements.txt"], "demo==1.2\r\n"))
        self.assertTrue(all(m == "GET" for m, _ in calls))
        with self.assertRaises(fixpr.FixError):
            fixpr.open_pr(plan, "", api=api)
        with self.assertRaises(fixpr.FixError):
            fixpr.plan(report(finding(1)), "PyPI|demo|1.0", "9.9", api=api)
        self.assertEqual(fixpr.open_pr(plan, "t", api=api), "https://github.com/o/r/pull/1")


class NotAffected(unittest.TestCase):
    def test_needs_a_justification(self):
        d = Path(tempfile.mkdtemp())
        try:
            with mock.patch.object(overrides, "PATH", d / "o.json"):
                rep = report(finding(1))
                items = [{"component": "PyPI|demo|1.0", "advisory": "CVE-1"}]
                args = dict(reason="we never call it here", author="nk", expires=(date.today() + timedelta(days=9)).isoformat())
                with self.assertRaises(overrides.OverrideError):
                    overrides.bulk(rep, "not_affected", items, **args)
                overrides.bulk(rep, "not_affected", items, justification="code_not_reachable", **args)
                self.assertIn("not_affected", overrides.apply(json.loads(json.dumps(rep)))["findings"][0])
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
