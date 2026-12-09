"""Mengumpulkan daftar paket: dari environment aktif atau requirements.txt."""
from __future__ import annotations

import os
import re
from typing import Iterable, Iterator, List, Optional

from .models import Package

try:  # Python 3.8+
    from importlib import metadata
except ImportError:  # pragma: no cover
    import importlib_metadata as metadata  # type: ignore


def normalize(name: str) -> str:
    """Normalisasi nama paket sesuai PEP 503."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def dist_name(dist) -> Optional[str]:
    """Package name from metadata, or None. Avoids dist.metadata["Name"], which emits a
    DeprecationWarning (Python 3.12+) when the key is missing from a broken dist-info."""
    try:
        meta = dist.metadata
        return meta.get("Name") if meta is not None else None
    except Exception:
        return None


def installed_distributions(paths: Optional[Iterable[str]] = None) -> Iterator["metadata.Distribution"]:
    """Distributions on sys.path, or only those found in the given site-packages directories."""
    seen = set()
    source = metadata.distributions(path=list(paths)) if paths else metadata.distributions()
    for dist in source:
        name = dist_name(dist)
        if not name:
            continue
        key = normalize(name)
        if key in seen:
            continue
        seen.add(key)
        yield dist


def installed_packages(paths: Optional[Iterable[str]] = None) -> List[Package]:
    pkgs = []
    for dist in installed_distributions(paths):
        pkgs.append(Package(dist_name(dist), dist.version, "installed"))
    return sorted(pkgs, key=lambda p: normalize(p.name))


_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_PIN_RE = re.compile(r"===?\s*([^\s,;]+)")


def parse_requirements(path: str, _seen=None) -> List[Package]:
    """Baca requirements.txt (mendukung -r include, komentar, extras, marker)."""
    _seen = _seen or set()
    real = os.path.abspath(path)
    if real in _seen:
        return []
    _seen.add(real)

    pkgs: List[Package] = []
    with open(path, "r", encoding="utf-8-sig") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            line = re.sub(r"\s+#.*$", "", line)  # komentar inline
            if line.startswith(("-r ", "--requirement")):
                inc = line.split(None, 1)[1].strip()
                inc = os.path.join(os.path.dirname(real), inc)
                pkgs.extend(parse_requirements(inc, _seen))
                continue
            if line.startswith("-") or "://" in line or line.startswith((".", "/")):
                continue  # opsi pip, URL, path lokal
            line = line.split(";", 1)[0].strip()  # buang environment marker
            m = _REQ_RE.match(line)
            if not m:
                continue
            pin = _PIN_RE.search(m.group(3) or "")
            pkgs.append(Package(m.group(1), pin.group(1) if pin else None, "requirements"))
    return pkgs


def parse_pipfile_lock(path: str) -> List[Package]:
    import json
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    pkgs = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = ((meta or {}).get("version") or "").lstrip("=")
            pkgs.append(Package(name, ver or None, "requirements"))
    return pkgs


def parse_toml_lock(path: str) -> List[Package]:
    """poetry.lock and uv.lock: read name/version from each [[package]] table."""
    blocks, cur, in_pkg = [], None, False
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if line == "[[package]]":
                cur, in_pkg = {}, True
                blocks.append(cur)
            elif line.startswith("["):
                in_pkg = False
            elif in_pkg and cur is not None:
                m = re.match(r'^(name|version)\s*=\s*"([^"]+)"', line)
                if m and m.group(1) not in cur:
                    cur[m.group(1)] = m.group(2)
    return [Package(b["name"], b.get("version"), "requirements") for b in blocks if "name" in b]


def load_packages(path: str) -> List[Package]:
    """Pick a parser from the file name: requirements*.txt, Pipfile.lock, poetry.lock, uv.lock."""
    base = os.path.basename(path).lower()
    if base == "pipfile.lock":
        return parse_pipfile_lock(path)
    if base.endswith(".lock"):
        return parse_toml_lock(path)
    return parse_requirements(path)
