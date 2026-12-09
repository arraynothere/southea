import json
import os
import unittest

from southea.collector import load_packages, normalize
from .helpers import tmpdir


class CollectorTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize("Typing_Extensions"), "typing-extensions")

    def test_requirements(self):
        with tmpdir() as d:
            with open(os.path.join(d, "more.txt"), "w") as fh:
                fh.write("flask==3.0.0\n")
            with open(os.path.join(d, "requirements.txt"), "w") as fh:
                fh.write("# c\nnumpy==1.26.0  # pinned\nrequests[socks]>=2 ; python_version>'3'\n"
                         "-r more.txt\ngit+https://example.test/x.git\n--index-url https://x\n")
            got = {(p.name, p.version) for p in load_packages(os.path.join(d, "requirements.txt"))}
        self.assertEqual(got, {("numpy", "1.26.0"), ("requests", None), ("flask", "3.0.0")})

    def test_pipfile_lock(self):
        with tmpdir() as d:
            path = os.path.join(d, "Pipfile.lock")
            with open(path, "w") as fh:
                json.dump({"default": {"requests": {"version": "==2.31.0"}},
                           "develop": {"pytest": {"version": "==8.0.0"}}}, fh)
            got = {(p.name, p.version) for p in load_packages(path)}
        self.assertEqual(got, {("requests", "2.31.0"), ("pytest", "8.0.0")})

    def test_poetry_lock(self):
        with tmpdir() as d:
            path = os.path.join(d, "poetry.lock")
            with open(path, "w") as fh:
                fh.write('[[package]]\nname = "idna"\nversion = "3.7"\n\n[package.dependencies]\nname = "no"\n\n'
                         '[[package]]\nname = "six"\nversion = "1.16.0"\n\n[[package.files]]\nfile = "x"\n')
            got = {(p.name, p.version) for p in load_packages(path)}
        self.assertEqual(got, {("idna", "3.7"), ("six", "1.16.0")})


if __name__ == "__main__":
    unittest.main()
