"""Command line interface."""
from __future__ import annotations

import argparse
import sys

from . import baseline as baseline_mod
from . import config as config_mod
from ._version import __version__
from .core import inspect, scan
from .models import SEVERITIES
from .typosquat import cache_path, update_popular

COMMANDS = ("scan", "inspect", "baseline", "update-popular")


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--offline", action="store_true", help="skip the OSV lookup")
    p.add_argument("--no-osv", action="store_true", help="disable the OSV check")
    p.add_argument("--no-static", action="store_true", help="disable static analysis")
    p.add_argument("--no-typosquat", action="store_true", help="disable the typosquatting check")
    p.add_argument("--min-severity", choices=SEVERITIES, help="show findings at or above this level (default: medium)")
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 on findings at or above this level (default: high)")
    p.add_argument("--ignore-rule", nargs="*", default=[], metavar="RULE", help="rule ids to skip")
    p.add_argument("--baseline", metavar="FILE", help="hide findings recorded in this baseline file")
    p.add_argument("--config", metavar="FILE", help="config file (default: .southea.json or pyproject.toml)")
    p.add_argument("--timeout", type=float, default=20.0, help="network timeout in seconds")
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("--json", action="store_true", help="same as --format json")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to a file")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress messages")


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="southea", description="Dependency security scanner for Python projects.")
    ap.add_argument("-V", "--version", action="version", version="southea " + __version__)
    sub = ap.add_subparsers(dest="command", metavar="{scan,inspect,baseline,update-popular}")

    s = sub.add_parser("scan", help="scan installed packages or a requirements/lock file (default)")
    s.add_argument("-r", "--requirements", metavar="FILE",
                   help="requirements.txt, Pipfile.lock, poetry.lock or uv.lock")
    s.add_argument("--ignore", nargs="*", default=[], metavar="PKG", help="package names to skip")
    s.add_argument("--site-packages", nargs="*", default=[], metavar="DIR",
                   help="scan these site-packages directories (e.g. another venv) instead of this interpreter")
    s.add_argument("--no-integrity", action="store_true", help="disable the RECORD hash check")
    _common(s)

    i = sub.add_parser("inspect", help="inspect a wheel, sdist or source directory without installing it")
    i.add_argument("target", help=".whl / .tar.gz / .zip file or a directory")
    _common(i)

    b = sub.add_parser("baseline", help="record current findings so later scans report only new ones")
    b.add_argument("-r", "--requirements", metavar="FILE")
    b.add_argument("--ignore", nargs="*", default=[], metavar="PKG")
    b.add_argument("--no-integrity", action="store_true")
    b.add_argument("--site-packages", nargs="*", default=[], metavar="DIR")
    b.add_argument("--baseline-out", default=".southea-baseline.json", metavar="FILE")
    _common(b)

    u = sub.add_parser("update-popular", help="download the popular package list used for typosquat checks")
    u.add_argument("--limit", type=int, default=5000)
    u.add_argument("--timeout", type=float, default=20.0)
    return ap


def _emit(report, a) -> None:
    fmt = "json" if a.json else a.format
    if fmt == "json":
        text = report.to_json()
    elif fmt == "sarif":
        text = report.to_sarif()
    else:
        from .report import render
        text = render(report, color=False if (a.no_color or a.output) else None)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "-V", "--version")):
        argv.insert(0, "scan")
    a = _parser().parse_args(argv)

    for stream in (sys.stdout, sys.stderr):  # avoid UnicodeEncodeError on old Windows consoles
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass

    if a.command == "update-popular":
        try:
            n = update_popular(a.limit, a.timeout)
        except RuntimeError as exc:
            print("Error: %s" % exc, file=sys.stderr)
            return 2
        print("Saved %d names to %s" % (n, cache_path()))
        return 0

    try:
        cfg, cfg_file = config_mod.load(a.config)
    except (OSError, ValueError) as exc:
        print("Config error: %s" % exc, file=sys.stderr)
        return 2

    min_sev = a.min_severity or cfg.get("min_severity") or ("low" if a.command == "baseline" else "medium")
    fail_on = a.fail_on or cfg.get("fail_on") or "high"
    ignore_rules = list(cfg.get("ignore_rules", [])) + list(a.ignore_rule)
    base = a.baseline or cfg.get("baseline")
    common = dict(use_osv=not a.no_osv, use_static=not a.no_static, use_typosquat=not a.no_typosquat,
                  offline=a.offline or bool(cfg.get("offline")), min_severity=min_sev,
                  ignore_rules=ignore_rules, extra_popular=cfg.get("extra_popular", []),
                  timeout=a.timeout, progress=None if (a.quiet or a.json or a.format != "text") else
                  (lambda m: print(m, file=sys.stderr)))
    try:
        if a.command == "inspect":
            report = inspect(a.target, baseline=base, **common)
        else:
            report = scan(a.requirements, ignore=list(cfg.get("ignore", [])) + list(a.ignore),
                          use_integrity=not a.no_integrity, site_paths=a.site_packages,
                          baseline=None if a.command == "baseline" else base, **common)
    except (OSError, ValueError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2

    if a.command == "baseline":
        n = baseline_mod.save(a.baseline_out, report.findings)
        print("Wrote %d finding(s) to %s" % (n, a.baseline_out))
        for err in report.errors:
            print("WARNING: " + err, file=sys.stderr)
        return 0 if report.complete else 2

    _emit(report, a)
    if not report.is_safe(fail_on):
        return 1
    return 0 if report.complete else 2


if __name__ == "__main__":
    sys.exit(main())
