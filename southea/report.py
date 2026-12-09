"""Output formats: terminal text, SARIF 2.1.0."""
from __future__ import annotations

import json
import os
import sys
from typing import Optional

from ._version import __version__
from .models import SEVERITIES, Report

_COLORS = {"critical": "1;41;97", "high": "1;31", "medium": "33", "low": "36", "info": "2"}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_CHECK_DESC = {"osv": "Known vulnerability or malware report (OSV)",
               "static": "Suspicious code pattern found by static analysis",
               "typosquat": "Package name resembles a popular package",
               "integrity": "Installed file differs from the hash recorded at install time"}
URL = "https://github.com/arraynothere/southea"


def supports_color(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR") or not getattr(stream, "isatty", lambda: False)():
        return False
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if not k.GetConsoleMode(h, ctypes.byref(mode)):
                return False
            return bool(k.SetConsoleMode(h, mode.value | 0x0004))
        except Exception:
            return False
    return os.environ.get("TERM") != "dumb"


def render(report: Report, color: Optional[bool] = None) -> str:
    use = supports_color() if color is None else color

    def paint(text, sev):
        return "\033[%sm%s\033[0m" % (_COLORS[sev], text) if use else text

    lines = ["", "southea %s" % __version__, "=" * 40,
             "Packages checked : %d" % len(report.packages),
             "Checks run       : %s" % (", ".join(report.checks_run) or "-"), ""]

    for pkg, items in report.by_package().items():
        top = items[0].severity
        lines.append(paint("[%s]" % top.upper(), top) + " %s %s" % (pkg, items[0].version or ""))
        for f in items:
            lines.append("   - (%s/%s) %s" % (f.check, f.rule or f.severity, f.title))
            if f.detail:
                lines.append("       " + f.detail)
            for ref in f.references[:1]:
                lines.append("       " + ref)
        lines.append("")

    if not report.findings:
        lines.append("No findings at the selected severity.")
    else:
        counts = {s: 0 for s in SEVERITIES}
        for f in report.findings:
            counts[f.severity] += 1
        lines.append("Summary: " + ", ".join("%d %s" % (counts[s], s) for s in reversed(SEVERITIES) if counts[s]))
    if report.suppressed:
        lines.append("%d finding(s) hidden by the baseline." % report.suppressed)
    for note in report.notes:
        lines.append("Note: " + note)
    for err in report.errors:
        lines.append(paint("WARNING: " + err, "high"))
    if not report.complete:
        lines.append("The result is incomplete. Do not treat it as clean.")
    lines.append("")
    return "\n".join(lines)


def to_sarif(report: Report) -> str:
    uri = (report.source or "requirements.txt").replace(os.sep, "/")
    rules, results = {}, []
    for f in report.findings:
        rid = "southea/" + (f.rule or f.check)
        rules.setdefault(rid, {"id": rid, "name": f.rule or f.check,
                               "shortDescription": {"text": _CHECK_DESC.get(f.check, f.check)},
                               "helpUri": URL})
        msg = "%s %s: %s." % (f.package, f.version or "", f.title)
        if f.detail:
            msg += " " + f.detail
        results.append({
            "ruleId": rid, "level": _SARIF_LEVEL[f.severity], "message": {"text": msg.replace("  ", " ")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}],
            "partialFingerprints": {"southea/v1": f.fingerprint()}})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "southea", "version": __version__,
                                         "informationUri": URL, "rules": list(rules.values())}},
                     "results": results}]}
    return json.dumps(doc, indent=2)
