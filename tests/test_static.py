import unittest

from southea.static import analyze_source


def rules(src):
    return {h["rule"]: h["sev"] for h in analyze_source(src.encode(), "mod.py")}


class StaticTests(unittest.TestCase):
    def test_clean_code(self):
        self.assertEqual(rules("def f(x):\n    return x + 1\n"), {})

    def test_decoded_exec_is_high(self):
        r = rules("import base64\nexec(base64.b64decode('aGk='))\n")
        self.assertEqual(r["obfuscated-exec"], "high")

    def test_plain_exec_is_low(self):
        self.assertEqual(rules("def f(c):\n    exec(c)\n")["dynamic-exec"], "low")

    def test_constant_exec_ignored(self):
        self.assertNotIn("dynamic-exec", rules("exec('x = 1')\n"))

    def test_import_alias_is_resolved(self):
        r = rules("import base64 as b\nexec(b.b64decode('aGk='))\n")
        self.assertIn("obfuscated-exec", r)

    def test_from_import_alias(self):
        self.assertIn("process", rules("from subprocess import run as r\nr(['ls'])\n"))

    def test_dunder_import_chain(self):
        self.assertIn("process", rules("__import__('os').system('id')\n"))

    def test_hardcoded_ip(self):
        r = rules("import socket\ns = socket.socket()\ns.connect(('45.33.32.156', 4444))\n")
        self.assertEqual(r["hardcoded-ip"], "medium")

    def test_private_ip_ignored(self):
        r = rules("import socket\ns = socket.socket()\ns.connect(('192.168.1.5', 80))\n")
        self.assertNotIn("hardcoded-ip", r)

    def test_blob_plus_exec_is_high(self):
        blob = "".join(chr(65 + (i * 7) % 26) + chr(97 + (i * 3) % 26) for i in range(120))
        r = rules("exec(compile(x, 'f', 'exec'))\nDATA = '%s'\n" % blob)
        self.assertEqual(r["blob-exec"], "high")

    def test_sensitive_paths_with_network(self):
        src = ("import requests\np1='.ssh/id_rsa'\np2='.aws/credentials'\np3='Login Data'\n")
        self.assertEqual(rules(src)["sensitive"], "high")

    def test_setup_py_network_and_process(self):
        src = "import urllib.request, subprocess\nsubprocess.run(['sh'])\nurllib.request.urlopen('http://x.test')\n"
        hits = analyze_source(src.encode(), "pkg-1.0/setup.py")
        self.assertIn("setup-net-exec", {h["rule"] for h in hits})

    def test_syntax_error_raises(self):
        with self.assertRaises(SyntaxError):
            analyze_source(b"exec(\n", "x.py")


if __name__ == "__main__":
    unittest.main()
