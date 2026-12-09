"""Compare installed files with the hashes pip recorded in the package's RECORD file."""
from __future__ import annotations

import base64
import hashlib
from typing import List, Optional

from .models import Finding


def _digest(path, algo: str) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return base64.urlsafe_b64encode(h.digest()).rstrip(b"=").decode()


def verify_distribution(dist, name: str, version: Optional[str]) -> List[Finding]:
    code_bad, bin_bad, other_bad, missing = [], [], [], []
    for f in dist.files or []:
        h = getattr(f, "hash", None)
        rel = str(f)
        if h is None or rel.endswith(".pyc") or "__pycache__" in rel:
            continue
        path = dist.locate_file(f)
        try:
            actual = _digest(path, h.mode)
        except FileNotFoundError:
            missing.append(rel)
            continue
        except (OSError, ValueError):
            continue
        if actual != h.value:
            if rel.endswith((".py", ".pth")):
                code_bad.append(rel)
            elif rel.endswith((".so", ".pyd", ".dll", ".dylib")):
                bin_bad.append(rel)
            else:
                other_bad.append(rel)

    def fmt(items):
        return "%d file(s): %s%s" % (len(items), ", ".join(items[:5]), " ..." if len(items) > 5 else "")

    out = []
    if code_bad:
        out.append(Finding(check="integrity", rule="record-mismatch-code", severity="high", package=name,
                           version=version, location=code_bad[0],
                           title="Code files changed after install (hash differs from RECORD)",
                           detail=fmt(code_bad) + ". Reinstall the package; if it keeps happening, investigate."))
    if bin_bad:
        out.append(Finding(check="integrity", rule="record-mismatch-binary", severity="medium", package=name,
                           version=version, location=bin_bad[0],
                           title="Native binaries changed after install (hash differs from RECORD)",
                           detail=fmt(bin_bad) + ". Common after repair tools (patchelf, strip) or distro "
                           "patching; reinstall from PyPI to confirm."))
    if other_bad:
        out.append(Finding(check="integrity", rule="record-mismatch", severity="medium", package=name,
                           version=version, location=other_bad[0],
                           title="Non-code files changed after install (hash differs from RECORD)",
                           detail=fmt(other_bad)))
    if missing:
        out.append(Finding(check="integrity", rule="record-missing", severity="low", package=name,
                           version=version, location=missing[0],
                           title="Files listed in RECORD are missing", detail=fmt(missing)))
    return out
