"""southea: dependency security scanner for Python projects.

    import southea
    report = southea.scan()
    report.show()
"""
from ._version import __version__
from .core import inspect, scan
from .models import Finding, Package, Report
from .typosquat import check_name as _check_name
from .typosquat import update_popular

__all__ = ["scan", "inspect", "check_typosquat", "update_popular",
           "Finding", "Package", "Report", "__version__"]


def check_typosquat(name, extra_popular=()):
    """Check one package name. Returns (severity, similar_to, reason, rule) or None."""
    return _check_name(name, extra_popular)
