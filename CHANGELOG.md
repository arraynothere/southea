# Changelog

## 0.2.0 - 2026-12-09

First public release.

- Supports Python 3.9 to 3.14 (3.15 prerelease checked in CI). Python 3.8 is no longer supported.
- No warnings under `-W error`: SPDX `license` metadata (setuptools >= 77), no deprecated `dist.metadata["Name"]` lookups, archives and HTTP errors are always closed.

- `scan`: OSV lookup (including `MAL-*` malware reports), AST static analysis, typosquat detection, `RECORD` integrity check.
- `inspect`: examine wheels, sdists and source directories without installing them.
- Lock file support: `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock`.
- `--site-packages` to scan another virtualenv.
- Baselines, per-rule ignores, `.southea.json` / `[tool.southea]` configuration.
- Text, JSON and SARIF 2.1.0 output. Exit code 2 for incomplete runs.
- `update-popular` to refresh the typosquat reference list.
