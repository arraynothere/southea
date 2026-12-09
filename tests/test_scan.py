import json
import os
import sys
import tarfile
import unittest
import zipfile

import southea
from southea.baseline import save as save_baseline
from southea.cli import main
from .helpers import make_dist, tmpdir

EVIL = (b"import base64\nexec(base64.b64decode('cHJpbnQoMSk='))\n")


class ScanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tmpdir()
        self.site = self._tmp.name
        make_dist(self.site, "evilpkg", "1.0", {"evilpkg/__init__.py": EVIL,
                                                 "evil.pth": b"import os; exec(os.environ['X'])\n"})
        make_dist(self.site, "reqeusts", "2.0", {"reqeusts/__init__.py": b"x = 1\n"})
        make_dist(self.site, "tampered", "1.0", {"tampered/__init__.py": b"x = 1\n"})
        with open(os.path.join(self.site, "tampered", "__init__.py"), "ab") as fh:
            fh.write(b"import os\n")
        make_dist(self.site, "hidden", "1.0", {"hidden/core.pyc": b"\x00\x00"})

    def tearDown(self):
        self._tmp.cleanup()

    def scan(self, **kw):
        kw.setdefault("offline", True)
        kw.setdefault("site_paths", [self.site])
        return southea.scan(**kw)

    def test_detects_all_check_types(self):
        r = self.scan(min_severity="low")
        got = {(f.package, f.rule) for f in r.findings}
        self.assertIn(("evilpkg", "obfuscated-exec"), got)
        self.assertIn(("evilpkg", "pth-exec"), got)
        self.assertIn(("reqeusts", "near-name"), got)
        self.assertIn(("tampered", "record-mismatch-code"), got)
        self.assertIn(("hidden", "pyc-only"), got)
        self.assertFalse(r.is_safe("high"))

    def test_ignore_package_and_rule(self):
        r = self.scan(ignore=["evilpkg"], ignore_rules=["near-name"], min_severity="low")
        names = {f.package for f in r.findings}
        self.assertNotIn("evilpkg", names)
        self.assertNotIn("reqeusts", names)

    def test_baseline_hides_known_findings(self):
        first = self.scan(min_severity="low")
        path = os.path.join(self.site, "base.json")
        save_baseline(path, first.findings)
        again = self.scan(min_severity="low", baseline=path)
        self.assertEqual(again.findings, [])
        self.assertEqual(again.suppressed, len(first.findings))

    def test_requirements_file(self):
        req = os.path.join(self.site, "requirements.txt")
        with open(req, "w") as fh:
            fh.write("evilpkg==1.0\nnot-installed-pkg==1.0\n")
        r = self.scan(requirements=req)
        self.assertTrue(any(f.package == "evilpkg" for f in r.findings))
        self.assertTrue(any("not installed" in n for n in r.notes))

    def test_json_and_sarif(self):
        r = self.scan()
        data = json.loads(r.to_json())
        self.assertIn("fingerprint", data["findings"][0])
        sarif = json.loads(r.to_sarif())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])

    def test_cli_exit_codes(self):
        self.assertEqual(main(["scan", "--site-packages", self.site, "--offline", "--quiet", "--no-color", "-o", os.devnull]), 1)
        self.assertEqual(main(["--site-packages", self.site, "--offline", "--quiet", "--ignore", "evilpkg", "tampered", "hidden", "reqeusts",
                               "--no-color", "--fail-on", "critical", "-o", os.devnull]), 0)

    def test_incomplete_run_exits_2(self):
        from unittest import mock
        from southea import osv

        def boom(*a, **k):
            raise osv.OSVError("down")
        with mock.patch.object(osv, "_request", boom):
            code = main(["--site-packages", self.site, "--no-static", "--no-typosquat", "--no-integrity", "--quiet", "-o", os.devnull])
        self.assertEqual(code, 2)


class InspectTests(unittest.TestCase):
    def test_wheel_and_sdist_without_installing(self):
        with tmpdir() as d:
            whl = os.path.join(d, "evilpkg-1.0-py3-none-any.whl")
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("evilpkg/__init__.py", EVIL)
            r = southea.inspect(whl, offline=True)
            self.assertTrue(any(f.rule == "obfuscated-exec" for f in r.findings))
            self.assertEqual(r.packages[0].version, "1.0")

            src = os.path.join(d, "setup.py")
            with open(src, "wb") as fh:
                fh.write(b"import urllib.request, subprocess\nsubprocess.run(['sh'])\n"
                         b"urllib.request.urlopen('http://x.test')\n")
            tgz = os.path.join(d, "badsdist-1.0.tar.gz")
            with tarfile.open(tgz, "w:gz") as tf:
                tf.add(src, arcname="badsdist-1.0/setup.py")
            r = southea.inspect(tgz, offline=True)
            self.assertTrue(any(f.rule == "setup-net-exec" for f in r.findings))

    def test_directory(self):
        with tmpdir() as d:
            with open(os.path.join(d, "app.py"), "wb") as fh:
                fh.write(EVIL)
            r = southea.inspect(d, offline=True)
            self.assertTrue(any(f.rule == "obfuscated-exec" for f in r.findings))

    def test_missing_target(self):
        with self.assertRaises(FileNotFoundError):
            southea.inspect("/no/such/thing")


if __name__ == "__main__":
    unittest.main()
