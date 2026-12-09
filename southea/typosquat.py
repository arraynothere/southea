"""Typosquatting detection: names that are one or two edits away from a popular package."""
from __future__ import annotations

import re
import json
import os
import urllib.request
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .collector import normalize
from ._version import __version__
from .models import Finding, Package

POPULAR = {normalize(n) for n in """
requests urllib3 numpy pandas scipy matplotlib django flask fastapi sqlalchemy pytest setuptools pip wheel
six boto3 botocore s3transfer awscli certifi idna charset-normalizer chardet cryptography cffi pycparser
pyyaml jinja2 markupsafe click colorama tqdm rich typer pydantic attrs packaging pyparsing python-dateutil
pytz tzdata typing-extensions importlib-metadata zipp pillow opencv-python scikit-learn scikit-image
tensorflow torch torchvision keras transformers tokenizers huggingface-hub openai anthropic langchain
beautifulsoup4 bs4 lxml html5lib soupsieve selenium scrapy aiohttp httpx httpcore h11 anyio sniffio
websockets websocket-client paramiko pynacl bcrypt psycopg2 psycopg2-binary pymysql mysqlclient pymongo
redis celery kombu gunicorn uvicorn starlette werkzeug itsdangerous gevent greenlet eventlet
sympy mpmath seaborn plotly bokeh dash networkx statsmodels joblib numba llvmlite h5py tables
pyarrow fsspec s3fs gcsfs google-api-core google-auth google-cloud-storage googleapis-common-protos
protobuf grpcio grpcio-tools azure-core azure-storage-blob msal oauthlib requests-oauthlib
python-dotenv dotenv decorator wrapt lazy-object-proxy astroid pylint flake8 black isort mypy
mccabe pycodestyle pyflakes autopep8 yapf coverage pytest-cov tox nox virtualenv pipenv poetry
twine docutils sphinx pygments babel alabaster snowballstemmer ipython jupyter notebook jupyterlab
ipykernel traitlets tornado pyzmq prompt-toolkit wcwidth parso jedi pexpect ptyprocess
pytest-mock pytest-asyncio mock nose faker factory-boy freezegun responses httpretty
simplejson ujson orjson msgpack toml tomli tomlkit pyyaml-include jsonschema pyrsistent
regex nltk spacy gensim textblob emoji unidecode python-slugify
discord discord-py tweepy python-telegram-bot telethon pyrogram pyttsx3 pyautogui pynput keyboard
pygame kivy pyqt5 pyside6 wxpython tkinter-tooltip pyinstaller cx-freeze py2exe
nmap python-nmap scapy shodan impacket pwntools pycryptodome pycrypto pyopenssl
yt-dlp youtube-dl pytube instaloader pyfiglet termcolor colorlog loguru
pexpect fabric invoke ansible docker kubernetes pyserial pyusb
flask-cors flask-sqlalchemy flask-login flask-wtf wtforms marshmallow alembic
djangorestframework django-cors-headers pillow-simd
""".split()}


URLS = ["https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json",
        "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"]
TIER1_RANKS = 1000  # only the top N downloaded names (plus the built-in list) can raise medium/high


def cache_path() -> str:
    base = os.environ.get("SOUTHEA_CACHE")
    if not base:
        base = (os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME")) \
            or os.path.join(os.path.expanduser("~"), ".cache")
        base = os.path.join(base, "southea")
    return os.path.join(base, "popular.json")


def _cached_names() -> List[str]:
    try:
        with open(cache_path(), "r", encoding="utf-8") as fh:
            return [normalize(n) for n in json.load(fh).get("names", [])]
    except (OSError, ValueError, AttributeError):
        return []


def update_popular(limit: int = 5000, timeout: float = 20.0) -> int:
    """Download the most downloaded PyPI projects and cache them. Returns how many names were saved."""
    last = None
    for url in URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "southea/" + __version__})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                rows = json.loads(resp.read().decode("utf-8"))["rows"]
            names = [normalize(r["project"]) for r in rows[:limit]]
            if not names:
                raise ValueError("empty list")
            path = cache_path()
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"names": names}, fh)
            os.replace(tmp, path)
            _INDEX.clear()
            return len(names)
        except (OSError, ValueError, KeyError) as exc:
            last = exc
    raise RuntimeError("Could not download the popular package list: %s" % last)


def _deletes(word: str, k: int = 2) -> Set[str]:
    out, frontier = {word}, {word}
    for _ in range(k):
        frontier = {w[:i] + w[i + 1:] for w in frontier for i in range(len(w))}
        out |= frontier
    return out


class _Index:
    """Deletion-neighbourhood index: finds names within 2 edits without comparing against every name."""

    def __init__(self, tier1: Set[str], names: Set[str]):
        self.tier1, self.names = tier1, names
        self.map: Dict[str, Set[str]] = {}
        self.skel: Dict[str, str] = {}
        for n in names:
            if len(n) < 4:
                continue
            self.skel.setdefault(_skeleton(n), n)
            for d in _deletes(n):
                self.map.setdefault(d, set()).add(n)

    def candidates(self, word: str) -> Set[str]:
        out: Set[str] = set()
        for d in _deletes(word):
            out |= self.map.get(d, set())
        return out


_INDEX: Dict[frozenset, _Index] = {}


def _index(extra: Iterable[str] = ()) -> _Index:
    extra_n = frozenset(normalize(x) for x in extra)
    if extra_n not in _INDEX:
        _INDEX.clear()
        cached = _cached_names()
        tier1 = set(POPULAR) | set(cached[:TIER1_RANKS])
        _INDEX[extra_n] = _Index(tier1, tier1 | set(cached) | set(extra_n))
    return _INDEX[extra_n]


def _osa(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein plus swapped neighbours)."""
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def _skeleton(name: str) -> str:
    """Fold look-alike characters: 0->o, 1->l, 3->e, 5->s, rn->m, vv->w."""
    s = name.translate(str.maketrans("0135", "oles"))
    return s.replace("rn", "m").replace("vv", "w")


_DOWN = {"high": "medium", "medium": "low", "low": "low"}


def check_name(name: str, extra_popular: Iterable[str] = ()) -> Optional[Tuple[str, str, str, str]]:
    """Return (severity, similar_to, reason, rule) or None."""
    idx = _index(extra_popular)
    n = normalize(name)
    if n in idx.names or len(n) < 4:
        return None
    best = None
    p = idx.skel.get(_skeleton(n))
    if p and p != n:
        sev = "high" if p in idx.tier1 else _DOWN["high"]
        return (sev, p, "look-alike characters (0/o, 1/l, rn/m)", "lookalike")
    for p in idx.candidates(n):
        if p == n or abs(len(p) - len(n)) > 2:
            continue
        dist = _osa(n, p)
        if dist == 1 and len(p) >= 5:
            sev, why = "medium", "one character added, removed, changed or swapped"
        elif dist == 2 and len(p) >= 8:
            sev, why = "low", "two characters different"
        else:
            continue
        if p not in idx.tier1:
            sev = _DOWN[sev]
        cand = (sev, p, why, "near-name")
        if best is None or sev_order(cand[0]) > sev_order(best[0]):
            best = cand
    return best


def sev_order(s: str) -> int:
    return ("low", "medium", "high").index(s)


def check(packages: List[Package], extra_popular: Iterable[str] = ()) -> List[Finding]:
    out = []
    for pkg in packages:
        r = check_name(pkg.name, extra_popular)
        if r:
            sev, similar, why, rule = r
            out.append(Finding(
                check="typosquat", rule=rule, severity=sev, package=pkg.name, version=pkg.version,
                title="Name is close to popular package '%s'" % similar,
                detail="%s. Make sure this is the package you meant." % why,
                references=["https://pypi.org/project/%s/" % normalize(pkg.name)]))
    return out
