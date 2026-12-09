"""Static analysis with the ast module. Scanned code is parsed, never imported or executed."""
from __future__ import annotations

import ast
import ipaddress
import os
import re
import tarfile
import warnings
import zipfile
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from .models import Finding, sev_rank

MAX_FILES = 5000
MAX_FILE_BYTES = 2_000_000

_DECODERS_LAST = {"b64decode", "b32decode", "b16decode", "a85decode", "b85decode",
                  "decompress", "unhexlify", "fromhex"}
_DECODERS_FULL = {"marshal.loads", "codecs.decode"}
_NET_MODULES = {"socket", "urllib", "urllib.request", "requests", "http.client", "httpx",
                "aiohttp", "ftplib", "smtplib", "websocket", "websockets"}
_SENSITIVE = (".ssh", "id_rsa", ".aws/credentials", "login data", "wallet.dat", "leveldb",
              ".kube/config", ".docker/config.json", "/etc/shadow", "cookies.sqlite", "metamask")
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=]{200,}")
_IP_URL_RE = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})")
_TRIGGER_RE = re.compile(
    rb"\b(?:eval|exec)\s*\(|subprocess|os\s*\.\s*(?:system|popen)|marshal|__import__|builtins"
    rb"|from\s+os\s+import[^\n]*\b(?:system|popen)\b")
_IP_BYTES = re.compile(rb"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
_BLOB_BYTES = re.compile(rb"[A-Za-z0-9+/=]{200,}")
_SENSITIVE_B = tuple(x.encode() for x in _SENSITIVE)
_PTH_BAD = ("exec", "eval", "base64", "subprocess", "urlopen", "socket", "__import__",
            "os.system", "compile(", "marshal")
_PTH_ALLOW = {"distutils-precedence.pth"}
_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".tox", ".mypy_cache",
              ".pytest_cache", "site-packages"}

Items = Iterator[Tuple[str, Optional[bytes]]]


def _call_name(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call) and _call_name(node.func) == "__import__" and node.args \
            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
        parts.append(node.args[0].value)  # __import__("os").system(...)
        return ".".join(reversed(parts))
    return ""


def _public_ip(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


class _Analyzer(ast.NodeVisitor):
    def __init__(self):
        self.hits: List[dict] = []
        self.has_exec = self.has_blob = self.has_net = self.has_proc = False
        self.sensitive = set()
        self.aliases: Dict[str, str] = {}

    def resolve(self, node) -> str:
        """Dotted call name with import aliases expanded (import x as y, from x import y as z)."""
        name = _call_name(node)
        head, _, rest = name.partition(".")
        full = self.aliases.get(head)
        return (full + ("." + rest if rest else "")) if full else name

    def has_decoder(self, node) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                name = self.resolve(sub.func)
                if name in _DECODERS_FULL or name.rsplit(".", 1)[-1] in _DECODERS_LAST:
                    return True
        return False

    def add(self, rule, sev, title, line, detail=""):
        self.hits.append(dict(rule=rule, sev=sev, title=title, line=line, detail=detail))

    def visit_Import(self, node):
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
        if any(a.name.split(".")[0] in _NET_MODULES or a.name in _NET_MODULES for a in node.names):
            self.has_net = True
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        for a in node.names:
            if a.name != "*":
                self.aliases[a.asname or a.name] = (mod + "." + a.name) if mod else a.name
        if mod in _NET_MODULES or mod.split(".")[0] in _NET_MODULES:
            self.has_net = True
        self.generic_visit(node)

    def visit_Call(self, node):
        name = self.resolve(node.func)
        last = name.rsplit(".", 1)[-1]
        arg0 = node.args[0] if node.args else None

        if name in ("eval", "exec", "builtins.eval", "builtins.exec"):
            if arg0 is not None and not isinstance(arg0, ast.Constant):
                self.has_exec = True
                if self.has_decoder(arg0):
                    self.add("obfuscated-exec", "high",
                             "Executes decoded or decompressed data (common obfuscation pattern)",
                             node.lineno, "%s() on decoded data" % name)
                else:
                    self.add("dynamic-exec", "low", "Dynamic code execution (eval/exec)", node.lineno)
        elif name in ("os.system", "os.popen") or name.startswith("subprocess."):
            self.has_proc = True
            self.add("process", "low", "Runs shell commands or subprocesses", node.lineno, name)
        elif name == "marshal.loads":
            self.add("marshal", "low", "Loads bytecode with marshal.loads", node.lineno)
        elif name == "__import__" and arg0 is not None and not isinstance(arg0, ast.Constant):
            self.add("dyn-import", "low", "Dynamic import with a non-literal module name", node.lineno)
        elif name == "getattr" and arg0 is not None and self.resolve(arg0) in ("__builtins__", "builtins") \
                and len(node.args) > 1 and not isinstance(node.args[1], ast.Constant):
            self.add("getattr-builtins", "low", "Obscured access to builtins via getattr", node.lineno)

        if name.startswith(("socket.", "urllib", "requests.", "http.client", "httpx.", "aiohttp.")) \
                or last == "urlopen":
            self.has_net = True
        if last in ("connect", "create_connection", "sendto") and isinstance(arg0, ast.Tuple) \
                and arg0.elts and isinstance(arg0.elts[0], ast.Constant) \
                and isinstance(arg0.elts[0].value, str) and _public_ip(arg0.elts[0].value):
            self.add("hardcoded-ip", "medium", "Connects to a hard-coded public IP address",
                     node.lineno, arg0.elts[0].value)
        self.generic_visit(node)

    def visit_Constant(self, node):
        v = node.value
        if isinstance(v, str):
            if len(v) >= 200 and _BLOB_RE.fullmatch(v) and len(set(v)) >= 20:
                self.has_blob = True
                self.add("blob", "medium", "Long encoded string (looks like a base64/hex payload)",
                         node.lineno, "%d characters" % len(v))
            elif len(v) < 300:
                m = _IP_URL_RE.search(v)
                if m and _public_ip(m.group(1)):
                    self.add("ip-url", "medium", "URL with a public IP address", node.lineno, m.group(0))
                low = v.lower()
                for s in _SENSITIVE:
                    if s in low:
                        self.sensitive.add(s)
        self.generic_visit(node)


def _worth_parsing(src: bytes) -> bool:
    """Cheap byte-level test so the (slow) AST pass only runs on files that can match a rule."""
    if _TRIGGER_RE.search(src) or _BLOB_BYTES.search(src) or _IP_BYTES.search(src):
        return True
    low = src.lower()
    return any(t in low for t in _SENSITIVE_B)


def analyze_source(source: bytes, filename: str = "") -> List[dict]:
    if not _worth_parsing(source):
        return []
    an = _Analyzer()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # scanned files may contain invalid escape sequences
        tree = ast.parse(source)
    an.visit(tree)
    if an.has_exec and an.has_blob:
        an.add("blob-exec", "high", "Encoded string plus dynamic execution in the same file", 1)
    n = len(an.sensitive)
    if n:
        sev = "high" if (n >= 3 and an.has_net) else "medium" if n >= 2 else "low"
        an.add("sensitive", sev, "References sensitive locations (SSH keys, cloud credentials, wallets, "
               "browser data)" + (" and contains network code" if an.has_net else ""), 1,
               ", ".join(sorted(an.sensitive)))
    if os.path.basename(filename) == "setup.py" and an.has_net and (an.has_proc or an.has_exec):
        an.add("setup-net-exec", "high",
               "setup.py uses the network and also runs commands or dynamic code (install-time execution)", 1)
    return an.hits


# --- sources of files -------------------------------------------------------

def iter_dist(dist) -> Tuple[List[str], Items]:
    files = list(dist.files or [])[:MAX_FILES]
    names = [str(f) for f in files]

    def gen():
        for f in files:
            rel = str(f)
            if rel.startswith("..") or not rel.endswith((".py", ".pth")):
                continue
            try:
                path = dist.locate_file(f)
                if path.stat().st_size > MAX_FILE_BYTES:
                    yield rel, None
                else:
                    yield rel, path.read_bytes()
            except OSError:
                continue
    return names, gen()


def iter_dir(root: str) -> Tuple[List[str], Items]:
    names, paths = [], []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in _SKIP_DIRS]
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            names.append(rel)
            if rel.endswith((".py", ".pth")) and len(paths) < MAX_FILES:
                paths.append((rel, full))

    def gen():
        for rel, full in paths:
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    yield rel, None
                else:
                    with open(full, "rb") as fh:
                        yield rel, fh.read()
            except OSError:
                continue
    return names, gen()


def iter_archive(path: str) -> Tuple[List[str], Items]:
    """Read a wheel / sdist without extracting anything to disk.

    The archive is opened with context managers: once to list names, and again lazily inside the
    generator, so no file handle stays open if the generator is never consumed.
    """
    low = path.lower()
    if low.endswith((".whl", ".zip", ".egg")):
        with zipfile.ZipFile(path) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()][:MAX_FILES]
        names = [i.filename for i in infos]

        def gen_zip():
            with zipfile.ZipFile(path) as zf:
                for i in infos:
                    if i.filename.endswith((".py", ".pth")):
                        yield i.filename, (None if i.file_size > MAX_FILE_BYTES else zf.read(i))
        return names, gen_zip()
    if low.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")):
        with tarfile.open(path) as tf:
            members = [m for m in tf.getmembers() if m.isfile()][:MAX_FILES]
        names = [m.name for m in members]

        def gen_tar():
            with tarfile.open(path) as tf:
                for m in members:
                    if m.name.endswith((".py", ".pth")):
                        if m.size > MAX_FILE_BYTES:
                            yield m.name, None
                            continue
                        fh = tf.extractfile(m)
                        if fh is not None:
                            with fh:
                                yield m.name, fh.read()
        return names, gen_tar()
    raise ValueError("Unsupported archive type: %s" % path)


# --- scanning ---------------------------------------------------------------

def scan_items(names: Iterable[str], items: Items, name: str, version: Optional[str]) -> List[Finding]:
    agg: Dict[str, dict] = {}

    def record(hit, rel):
        a = agg.setdefault(hit["rule"], dict(sev=hit["sev"], title=hit["title"], locs=[], count=0, extra=set()))
        if sev_rank(hit["sev"]) > sev_rank(a["sev"]):
            a["sev"] = hit["sev"]
        a["count"] += 1
        if len(a["locs"]) < 3:
            a["locs"].append("%s:%s" % (rel, hit["line"]) if hit["line"] else rel)
        if hit["detail"] and len(a["extra"]) < 3:
            a["extra"].add(hit["detail"])

    for rel, data in items:
        if data is None:
            continue  # larger than MAX_FILE_BYTES
        if rel.endswith(".pth"):
            if os.path.basename(rel) in _PTH_ALLOW:
                continue
            for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                s = line.strip()
                if s.startswith(("import ", "import\t")) and any(k in s for k in _PTH_BAD):
                    record(dict(rule="pth-exec", sev="high", line=n, detail=s[:80],
                                title="A .pth file runs code at interpreter start-up (persistence technique)"), rel)
            continue
        try:
            hits = analyze_source(data, rel)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        for h in hits:
            record(h, rel)

    nameset = set(names)
    for rel in nameset:
        if rel.endswith(".pyc") and "__pycache__" not in rel and rel[:-1] not in nameset:
            record(dict(rule="pyc-only", sev="medium", line=0, detail="",
                        title="Compiled .pyc file shipped without its source"), rel)

    out = []
    for rule, a in agg.items():
        detail = "%d occurrence(s). e.g. %s" % (a["count"], ", ".join(a["locs"]))
        if a["extra"]:
            detail += " | " + "; ".join(sorted(a["extra"]))
        out.append(Finding(check="static", rule=rule, severity=a["sev"], package=name, version=version,
                           title=a["title"], detail=detail, location=a["locs"][0]))
    return out


def scan_distribution(dist, name: str, version: Optional[str]) -> List[Finding]:
    names, items = iter_dist(dist)
    return scan_items(names, items, name, version)
