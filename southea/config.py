"""Project configuration: .southea.json, or [tool.southea] in pyproject.toml (Python 3.11+ only)."""
from __future__ import annotations

import json
import os
from typing import Optional, Tuple

from .models import SEVERITIES

_KEYS = {"ignore", "ignore_rules", "min_severity", "fail_on", "extra_popular", "baseline", "offline"}


def _validate(data: dict, where: str) -> dict:
    unknown = set(data) - _KEYS
    if unknown:
        raise ValueError("%s: unknown option(s): %s" % (where, ", ".join(sorted(unknown))))
    for key in ("min_severity", "fail_on"):
        if key in data and data[key] not in SEVERITIES:
            raise ValueError("%s: %s must be one of %s" % (where, key, ", ".join(SEVERITIES)))
    for key in ("ignore", "ignore_rules", "extra_popular"):
        if key in data and not isinstance(data[key], list):
            raise ValueError("%s: %s must be a list" % (where, key))
    return data


def load(path: Optional[str] = None, cwd: Optional[str] = None) -> Tuple[dict, Optional[str]]:
    """Return (options, file_used). An explicit path that does not exist raises FileNotFoundError."""
    cwd = cwd or os.getcwd()
    if path:
        if not os.path.isfile(path):
            raise FileNotFoundError("Config file not found: %s" % path)
        candidates = [path]
    else:
        candidates = [os.path.join(cwd, ".southea.json"), os.path.join(cwd, "pyproject.toml")]
    for p in candidates:
        if not os.path.isfile(p):
            continue
        if p.endswith(".toml"):
            try:
                import tomllib  # type: ignore
            except ImportError:
                continue
            with open(p, "rb") as fh:
                data = tomllib.load(fh).get("tool", {}).get("southea", {})
        else:
            with open(p, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        if data:
            return _validate(data, p), p
    return {}, None
