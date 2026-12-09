"""Regression tests: southea must not emit warnings (deprecations, unclosed files)."""
import gc
import os
import tarfile
import unittest
import warnings
import zipfile

import southea
from southea import collector, osv
from .helpers import make_dist, tmpdir


class NoWarningTests(unittest.TestCase):
    def setUp(self):
        # Record instead of raising: code under test may catch exceptions and hide a warning-as-error.
        self._ctx = warnings.catch_warnings(record=True)
        self.caught = self._ctx.__enter__()
        warnings.simplefilter("always")

    def tearDown(self):
        gc.collect()
        self._ctx.__exit__(None, None, None)
        self.assertEqual([str(w.message) for w in self.caught], [])

    def test_dist_info_without_name(self):
        with tmpdir() as d:
            info = os.path.join(d, "broken-1.0.dist-info")
            os.makedirs(info)
            with open(os.path.join(info, "METADATA"), "w") as fh:
                fh.write("Metadata-Version: 2.1\nVersion: 1.0\n")
            make_dist(d, "fine", "1.0", {"fine/__init__.py": b"x = 1\n"})
            names = [p.name for p in collector.installed_packages([d])]
            self.assertEqual(names, ["fine"])
            southea.scan(offline=True, site_paths=[d])

    def test_archives_are_closed_even_if_unused(self):
        with tmpdir() as d:
            whl = os.path.join(d, "x-1.0-py3-none-any.whl")
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("x/__init__.py", "a = 1\n")
            src = os.path.join(d, "mod.py")
            with open(src, "wb") as fh:
                fh.write(b"a = 1\n")
            tgz = os.path.join(d, "y-1.0.tar.gz")
            with tarfile.open(tgz, "w:gz") as tf:
                tf.add(src, arcname="y-1.0/mod.py")
            for target in (whl, tgz):
                southea.inspect(target, offline=True, use_static=False)
                southea.inspect(target, offline=True)
            gc.collect()

    def test_old_python_invalid_escape_in_scanned_code(self):
        # Scanned code may trigger SyntaxWarning (invalid escapes); southea must swallow it.
        with tmpdir() as d:
            with open(os.path.join(d, "app.py"), "wb") as fh:
                fh.write(b"import subprocess\nsubprocess.run('x')\nPAT = '\\d+'\n")
            southea.inspect(d, offline=True, min_severity="low")

    def test_http_error_is_closed(self):
        import io
        import urllib.error
        from unittest import mock
        err = urllib.error.HTTPError("http://x", 404, "nf", {}, io.BytesIO(b""))
        with mock.patch.object(osv.urllib.request, "urlopen", side_effect=err):
            with self.assertRaises(osv.OSVError):
                osv._request("GET", "http://x", retries=1)
        gc.collect()


if __name__ == "__main__":
    unittest.main()
