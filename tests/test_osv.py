import unittest
from unittest import mock

from southea import osv
from southea.models import Package


def fake_request(method, url, payload=None, timeout=20, retries=3):
    if url.endswith("querybatch"):
        out = []
        for q in payload["queries"]:
            n = q["package"]["name"]
            if n == "evilpkg":
                out.append({"vulns": [{"id": "MAL-2024-1"}]})
            elif n == "paged" and "page_token" not in q:
                out.append({"vulns": [{"id": "GHSA-1"}], "next_page_token": "t"})
            elif n == "paged":
                out.append({"vulns": [{"id": "GHSA-2"}]})
            else:
                out.append({})
        return {"results": out}
    vid = url.rsplit("/", 1)[1]
    if vid.startswith("MAL"):
        return {"id": vid, "summary": "Malicious code in evilpkg"}
    return {"id": vid, "summary": "bug " + vid, "aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"name": "paged"}, "ranges": [{"events": [{"fixed": "2.0"}]}]}]}


class OSVTests(unittest.TestCase):
    def test_malware_and_pagination(self):
        pkgs = [Package("evilpkg", "1.0"), Package("paged", "1.0"), Package("fine", "1.0"), Package("nover")]
        with mock.patch.object(osv, "_request", fake_request):
            findings, errors, notes = osv.query(pkgs)
        by = {(f.package, f.rule): f for f in findings}
        self.assertEqual(by[("evilpkg", "osv-malware")].severity, "critical")
        self.assertEqual(len([f for f in findings if f.package == "paged"]), 2)
        self.assertIn("Fixed in 2.0", by[("paged", "osv-vuln")].detail)
        self.assertEqual(errors, [])
        self.assertTrue(any("nover" in n for n in notes))

    def test_network_failure_is_reported(self):
        def boom(*a, **k):
            raise osv.OSVError("offline")
        with mock.patch.object(osv, "_request", boom):
            findings, errors, _ = osv.query([Package("x", "1")])
        self.assertEqual(findings, [])
        self.assertIn("did NOT run", errors[0])


if __name__ == "__main__":
    unittest.main()
