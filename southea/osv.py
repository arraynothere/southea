"""OSV.dev lookups (PyPI advisories plus the OpenSSF malicious-packages feed, IDs starting with MAL-)."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Tuple

from ._version import __version__
from .collector import normalize
from .models import Finding, Package

API = "https://api.osv.dev/v1"
MAX_PAGES = 20
_SEV_MAP = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


class OSVError(Exception):
    pass


def _request(method: str, url: str, payload=None, timeout: float = 20.0, retries: int = 3) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json", "User-Agent": "southea/" + __version__}
    last = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            last = exc
            exc.close()  # release the response socket (avoids ResourceWarning)
            if exc.code not in (429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last = exc
        if attempt < retries - 1:
            time.sleep(1.5 * (attempt + 1))
    raise OSVError(str(getattr(last, "reason", last)))


def _severity(vuln: dict) -> str:
    if vuln.get("id", "").startswith("MAL-"):
        return "critical"
    ds = vuln.get("database_specific") or {}
    return _SEV_MAP.get(str(ds.get("severity", "")).upper(), "medium")


def _fixed_versions(vuln: dict, name: str) -> List[str]:
    out = set()
    for aff in vuln.get("affected", []) or []:
        if normalize((aff.get("package") or {}).get("name", "")) != normalize(name):
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    out.add(ev["fixed"])
    return sorted(out)


def _hits_for_chunk(chunk: List[Package], timeout: float) -> List[Tuple[Package, str]]:
    queries = [{"package": {"name": p.name, "ecosystem": "PyPI"}, "version": p.version} for p in chunk]
    hits, tokens, pending = [], {}, list(range(len(chunk)))
    for _ in range(MAX_PAGES):
        payload = {"queries": [dict(queries[i], page_token=tokens[i]) if i in tokens else queries[i]
                               for i in pending]}
        data = _request("POST", API + "/querybatch", payload, timeout)
        nxt = []
        for i, res in zip(pending, data.get("results", [])):
            res = res or {}
            hits.extend((chunk[i], v["id"]) for v in res.get("vulns", []) or [])
            if res.get("next_page_token"):
                tokens[i] = res["next_page_token"]
                nxt.append(i)
        pending = nxt
        if not pending:
            break
    return hits


def query(packages: List[Package], timeout: float = 20.0, batch_size: int = 500,
          workers: int = 8) -> Tuple[List[Finding], List[str], List[str]]:
    """Return (findings, errors, notes)."""
    findings: List[Finding] = []
    errors: List[str] = []
    notes: List[str] = []

    pkgs = [p for p in packages if p.version]
    unpinned = [p.name for p in packages if not p.version]
    if unpinned:
        notes.append("OSV skipped %d package(s) without an exact version (e.g. %s). Pin them with == to check them."
                     % (len(unpinned), ", ".join(unpinned[:3])))

    hits: List[Tuple[Package, str]] = []
    try:
        for i in range(0, len(pkgs), batch_size):
            hits.extend(_hits_for_chunk(pkgs[i:i + batch_size], timeout))
    except OSVError as exc:
        errors.append("Could not reach OSV (%s). Online vulnerability and malware lookup did NOT run." % exc)
        return findings, errors, notes

    seen = set()
    hits = [h for h in hits if not ((h[0].name, h[0].version, h[1]) in seen or seen.add((h[0].name, h[0].version, h[1])))]
    ids = sorted({vid for _, vid in hits})
    details: Dict[str, dict] = {}

    def fetch(vid: str):
        try:
            return vid, _request("GET", "%s/vulns/%s" % (API, vid), None, timeout)
        except OSVError:
            return vid, None

    if ids:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for vid, det in ex.map(fetch, ids):
                if det:
                    details[vid] = det
        if len(details) < len(ids):
            notes.append("Could not fetch details for %d advisory ID(s); they are listed without a summary."
                         % (len(ids) - len(details)))

    for pkg, vid in hits:
        det = details.get(vid) or {"id": vid}
        if det.get("withdrawn"):
            continue
        is_mal = vid.startswith("MAL-")
        summary = det.get("summary") or (det.get("details") or "").strip().split("\n")[0][:160] \
            or "No description available"
        aliases = list(det.get("aliases", []) or [])
        fixed = _fixed_versions(det, pkg.name)
        detail = vid + (" (%s)" % ", ".join(aliases[:4]) if aliases else "")
        if is_mal:
            detail += ". Reported as malicious. Remove it and rotate any credentials it could have read."
        elif fixed:
            detail += ". Fixed in %s" % fixed[0]
        findings.append(Finding(
            check="osv", rule="osv-malware" if is_mal else "osv-vuln", severity=_severity(det),
            package=pkg.name, version=pkg.version,
            title=("Malicious package: " if is_mal else "Known vulnerability: ") + summary,
            detail=detail, references=["https://osv.dev/vulnerability/" + vid]))
    return findings, errors, notes
