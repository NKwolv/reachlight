"""Run with: python -m unittest discover -s tests"""
import copy
import unittest
from unittest import mock

from sbomapp import monitor
from sbomapp.recheck import sync_bom

PURL = "pkg:pypi/demo@1.0"
KEY = "PyPI|demo|1.0"


def finding(n, severity="medium", fix="1.1"):
    return {"id": f"CVE-{n}", "osv_ids": [f"GHSA-{n}"], "aliases": [f"CVE-{n}", f"GHSA-{n}"], "cves": [],
            "severity": severity, "cvss_score": None, "recommended_version": fix, "fixed_versions": [fix],
            "component": KEY, "component_name": "demo", "purl": PURL, "summary": "s",
            "reachability": {"state": "imported"}, "risk": 30, "priority": "P3", "epss": None, "kev": None}


def report(*findings):
    return {"options": {"nvd_lookup": False}, "findings": [copy.deepcopy(f) for f in findings],
            "components": [{"key": KEY, "ecosystem": "PyPI", "name": "demo", "version": "1.0", "purl": PURL}],
            "summary": {}}


def run(rep, ids, records, fresh):
    with mock.patch.object(monitor, "query_osv", return_value={KEY: ids} if ids else {}), \
         mock.patch.object(monitor, "fetch_records", return_value=records), \
         mock.patch.object(monitor, "build_findings", return_value=[copy.deepcopy(f) for f in fresh]), \
         mock.patch.object(monitor, "fill_severity_from_cves"), \
         mock.patch("sbomapp.supplychain.mark_malicious"):
        return monitor.recheck(rep)


class Recheck(unittest.TestCase):
    def test_publisher_raises_and_lowers_severity(self):
        rep = report(finding(1, "medium"), finding(2, "critical"))
        records = {"GHSA-1": {}, "GHSA-2": {}}
        alerts = run(rep, list(records), records, [finding(1, "high", "1.2"), finding(2, "low")])
        got = {f["id"]: (f["severity"], f["recommended_version"]) for f in rep["findings"]}
        self.assertEqual(got, {"CVE-1": ("high", "1.2"), "CVE-2": ("low", "1.1")})
        details = sorted(a["detail"] for a in alerts if a["type"] == "severity_changed")
        self.assertEqual(details, ["publisher lowered severity: critical → low",
                                   "publisher raised severity: medium → high"])
        self.assertIn("fix_changed", [a["type"] for a in alerts])

    def test_missing_rating_is_not_a_downgrade(self):
        rep = report(finding(1, "high"))
        alerts = run(rep, ["GHSA-1"], {"GHSA-1": {}}, [finding(1, "unknown")])
        self.assertEqual(rep["findings"][0]["severity"], "high")
        self.assertEqual(alerts, [])

    def test_withdrawn_advisory_moves_aside(self):
        rep = report(finding(1), finding(2))
        alerts = run(rep, ["GHSA-1"], {"GHSA-1": {}}, [finding(1)])
        self.assertEqual([f["id"] for f in rep["findings"]], ["CVE-1"])
        self.assertEqual([f["id"] for f in rep["withdrawn"]], ["CVE-2"])
        self.assertEqual([a["type"] for a in alerts], ["withdrawn"])
        bom = {"vulnerabilities": [{"id": f"CVE-{n}", "affects": [{"ref": PURL}], "ratings": [{"severity": "medium"}]}
                                   for n in (1, 2)]}
        self.assertEqual([v["id"] for v in sync_bom(bom, rep)["vulnerabilities"]], ["CVE-1"])

    def test_failed_record_download_removes_and_changes_nothing(self):
        rep = report(finding(1, "critical"))
        alerts = run(rep, ["GHSA-1"], {}, [])
        self.assertEqual((rep["findings"][0]["severity"], alerts), ("critical", []))

    def test_empty_answer_for_many_findings_is_distrusted(self):
        rep = report(*[finding(n) for n in range(6)])
        alerts = run(rep, [], {}, [])
        self.assertEqual((len(rep["findings"]), alerts), (6, []))


if __name__ == "__main__":
    unittest.main()
