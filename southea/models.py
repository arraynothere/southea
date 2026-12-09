"""Data structures."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")


def sev_rank(severity: str) -> int:
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        raise ValueError("severity must be one of: %s" % ", ".join(SEVERITIES))


@dataclass
class Package:
    name: str
    version: Optional[str] = None
    source: str = "installed"  # "installed" | "requirements"


@dataclass
class Finding:
    check: str  # osv | static | typosquat | integrity
    severity: str
    package: str
    version: Optional[str]
    title: str
    detail: str = ""
    location: Optional[str] = None
    references: List[str] = field(default_factory=list)
    rule: str = ""

    def fingerprint(self) -> str:
        """Stable id used by baselines. Ignores file locations so line shifts do not matter."""
        key = "|".join([self.check, self.rule, self.package.lower().replace("_", "-"),
                        self.version or "", self.title, ",".join(self.references)])
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


@dataclass
class Report:
    packages: List[Package] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)   # checks that failed to run
    notes: List[str] = field(default_factory=list)
    checks_run: List[str] = field(default_factory=list)
    source: Optional[str] = None                      # requirements file or inspected target
    suppressed: int = 0                               # findings hidden by a baseline

    @property
    def max_severity(self) -> Optional[str]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=sev_rank)

    @property
    def complete(self) -> bool:
        """False if any check failed to run (for example OSV was unreachable)."""
        return not self.errors

    def is_safe(self, fail_on: str = "high") -> bool:
        limit = sev_rank(fail_on)
        return all(sev_rank(f.severity) < limit for f in self.findings)

    def by_package(self) -> Dict[str, List[Finding]]:
        out: Dict[str, List[Finding]] = {}
        for f in self.findings:
            out.setdefault(f.package, []).append(f)
        return out

    def to_dict(self) -> dict:
        d = asdict(self)
        for raw, f in zip(d["findings"], self.findings):
            raw["fingerprint"] = f.fingerprint()
        d["max_severity"] = self.max_severity
        d["complete"] = self.complete
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_sarif(self) -> str:
        from .report import to_sarif
        return to_sarif(self)

    def show(self, color: Optional[bool] = None, file=None) -> None:
        import sys
        from .report import render
        print(render(self, color=color), file=file or sys.stdout)
