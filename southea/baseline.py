"""Baselines: record today's findings so later runs only report new ones."""
from __future__ import annotations

import json
from typing import Iterable, Set

from .models import Finding


def save(path: str, findings: Iterable[Finding]) -> int:
    fps = sorted({f.fingerprint() for f in findings})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "fingerprints": fps}, fh, indent=2)
        fh.write("\n")
    return len(fps)


def load(path: str) -> Set[str]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return set(data.get("fingerprints", []))
