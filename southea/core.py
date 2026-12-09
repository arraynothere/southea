"""Public entry points: scan() and inspect()."""
from __future__ import annotations

import os
import re
from typing import Callable, Iterable, List, Optional, Union

from . import baseline as baseline_mod
from . import collector, integrity, osv, static, typosquat
from .collector import normalize
from .models import Finding, Package, Report, sev_rank

Baseline = Union[str, Iterable[str], None]


def _finalize(report: Report, findings: List[Finding], min_severity: str,
              ignore_rules: Iterable[str], baseline: Baseline) -> Report:
    limit, rules = sev_rank(min_severity), set(ignore_rules)
    kept = [f for f in findings if sev_rank(f.severity) >= limit and f.rule not in rules]
    if baseline:
        known = set(baseline_mod.load(baseline)) if isinstance(baseline, str) else set(baseline)
        before = len(kept)
        kept = [f for f in kept if f.fingerprint() not in known]
        report.suppressed = before - len(kept)
    report.findings = sorted(kept, key=lambda f: (-sev_rank(f.severity), normalize(f.package), f.check, f.rule))
    return report


def scan(requirements: Optional[str] = None, *, use_osv: bool = True, use_static: bool = True,
         use_typosquat: bool = True, use_integrity: bool = True, offline: bool = False,
         site_paths: Iterable[str] = (), min_severity: str = "medium", ignore: Iterable[str] = (), ignore_rules: Iterable[str] = (),
         baseline: Baseline = None, extra_popular: Iterable[str] = (), timeout: float = 20.0,
         progress: Optional[Callable[[str], None]] = None) -> Report:
    """Scan the active environment, or the packages listed in a requirements/lock file.

    requirements   requirements.txt, Pipfile.lock, poetry.lock or uv.lock. None = installed packages.
    offline        skip the OSV lookup (no network needed).
    site_paths     scan these site-packages directories (e.g. another venv) instead of sys.path.
    min_severity   hide findings below this level: info, low, medium, high, critical.
    ignore         package names to skip.
    ignore_rules   rule ids to skip (for example "dynamic-exec").
    baseline       path to a baseline file, or a set of fingerprints; matching findings are hidden.
    extra_popular  additional package names to protect against typosquatting.
    """
    sev_rank(min_severity)
    say = progress or (lambda msg: None)
    ignore_set = {normalize(x) for x in ignore}
    site_paths = list(site_paths)
    dists = {normalize(collector.dist_name(d)): d for d in collector.installed_distributions(site_paths)}

    report = Report(source=requirements)
    if requirements:
        pkgs = collector.load_packages(requirements)
        for p in pkgs:  # no exact version in the file: fall back to the installed one
            if not p.version and normalize(p.name) in dists:
                p.version = dists[normalize(p.name)].version
    else:
        pkgs = collector.installed_packages(site_paths)
    pkgs = [p for p in pkgs if normalize(p.name) not in ignore_set]
    report.packages = pkgs
    findings: List[Finding] = []

    if use_osv and not offline:
        say("Querying OSV for %d package(s)..." % len(pkgs))
        f, errs, notes = osv.query(pkgs, timeout=timeout)
        findings += f
        report.errors += errs
        report.notes += notes
        report.checks_run.append("osv")
    elif use_osv:
        report.notes.append("Offline mode: the OSV lookup was skipped.")

    if use_typosquat:
        say("Checking package names...")
        findings += typosquat.check(pkgs, extra_popular)
        report.checks_run.append("typosquat")

    if use_static or use_integrity:
        missing = 0
        for i, p in enumerate(pkgs, 1):
            key = normalize(p.name)
            if key == "southea":  # its own source contains the detection patterns
                continue
            dist = dists.get(key)
            if dist is None:
                missing += 1
                continue
            say("Inspecting [%d/%d] %s" % (i, len(pkgs), p.name))
            try:
                if use_static:
                    findings += static.scan_distribution(dist, p.name, p.version)
                if use_integrity:
                    findings += integrity.verify_distribution(dist, p.name, p.version)
            except Exception as exc:  # one broken package must not stop the whole run
                report.errors.append("Inspection failed for %s: %s" % (p.name, exc))
        if use_static:
            report.checks_run.append("static")
        if use_integrity:
            report.checks_run.append("integrity")
        if missing:
            report.notes.append("%d listed package(s) are not installed; static and integrity checks "
                                "were skipped for them." % missing)

    return _finalize(report, findings, min_severity, ignore_rules, baseline)


_EXT = re.compile(r"\.(whl|zip|egg|tar\.gz|tgz|tar\.bz2|tar\.xz|tar)$", re.I)


def _artifact_name(path: str):
    base = _EXT.sub("", os.path.basename(path))
    parts = base.split("-")
    if path.lower().endswith(".whl") and len(parts) >= 2:
        return parts[0], parts[1]
    if "-" in base and base.rsplit("-", 1)[1][:1].isdigit():
        n, v = base.rsplit("-", 1)
        return n, v
    return base, None


def inspect(target: str, *, use_osv: bool = True, use_static: bool = True, use_typosquat: bool = True,
            offline: bool = False, min_severity: str = "medium", ignore_rules: Iterable[str] = (),
            baseline: Baseline = None, extra_popular: Iterable[str] = (), timeout: float = 20.0,
            progress: Optional[Callable[[str], None]] = None) -> Report:
    """Inspect a wheel/sdist archive BEFORE installing it, or a source directory.

    Archives are read in memory; nothing is extracted or executed.
    """
    sev_rank(min_severity)
    say = progress or (lambda msg: None)
    report = Report(source=target)
    findings: List[Finding] = []

    if os.path.isdir(target):
        name, version = os.path.basename(os.path.abspath(target)), None
        names, items = static.iter_dir(target)
        is_pkg = False
    elif os.path.isfile(target):
        name, version = _artifact_name(target)
        names, items = static.iter_archive(target)
        is_pkg = True
        report.packages = [Package(name, version, "archive")]
    else:
        raise FileNotFoundError("No such file or directory: %s" % target)

    if is_pkg and use_osv and not offline:
        say("Querying OSV for %s %s..." % (name, version or ""))
        f, errs, notes = osv.query(report.packages, timeout=timeout)
        findings += f
        report.errors += errs
        report.notes += notes
        report.checks_run.append("osv")
    elif is_pkg and use_osv:
        report.notes.append("Offline mode: the OSV lookup was skipped.")
    if is_pkg and use_typosquat:
        findings += typosquat.check(report.packages, extra_popular)
        report.checks_run.append("typosquat")
    if use_static:
        say("Analyzing source...")
        findings += static.scan_items(names, items, name, version)
        report.checks_run.append("static")
    return _finalize(report, findings, min_severity, ignore_rules, baseline)
