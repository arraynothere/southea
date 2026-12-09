# southea

[![CI](https://github.com/arraynothere/southea/actions/workflows/ci.yml/badge.svg)](https://github.com/arraynothere/southea/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

southea checks the third-party packages in a Python project for signs of malware, known vulnerabilities, tampering and fake names. It works as a command line tool and as a library (`import southea`).

It has no dependencies, needs Python 3.9 or newer (tested up to 3.14), and runs on Linux, macOS, Windows and Termux. It never imports or executes the code it scans. Source files are only parsed.

```
$ southea scan
[HIGH] evilpkg 1.0
   - (static/obfuscated-exec) Executes decoded or decompressed data (common obfuscation pattern)
       1 occurrence(s). e.g. evilpkg/__init__.py:2 | exec() on decoded data
   - (static/pth-exec) A .pth file runs code at interpreter start-up (persistence technique)
       1 occurrence(s). e.g. evil.pth:1 | import os; exec(os.environ['X'])

[MEDIUM] reqeusts 2.0
   - (typosquat/near-name) Name is close to popular package 'requests'

Summary: 2 high, 1 medium
```

## Contents

- [What it checks](#what-it-checks)
- [Install](#install)
- [Quick start](#quick-start)
- [Command line](#command-line)
- [Python API](#python-api)
- [Rules](#rules)
- [Configuration](#configuration)
- [Baselines](#baselines)
- [Using it in CI](#using-it-in-ci)
- [Output formats and exit codes](#output-formats-and-exit-codes)
- [Platform notes](#platform-notes)
- [Limitations](#limitations)
- [Development](#development)
- [License](#license)

## What it checks

| Check | What it does |
|---|---|
| `osv` | Looks up every `name + version` on [OSV.dev](https://osv.dev). This covers PyPI advisories and the OpenSSF malicious-packages feed (IDs starting with `MAL-`). Needs internet. |
| `static` | Parses the `.py` and `.pth` files of each package with `ast` and looks for patterns that malware tends to use: `exec`/`eval` on decoded data, long base64 blobs, hard-coded IPs, code that reads SSH keys or cloud credentials next to network code, `.pth` files that run code, install-time network access in `setup.py`, and compiled `.pyc` files shipped without source. Aliases such as `import base64 as b` and `from os import system` are resolved. |
| `typosquat` | Compares package names to popular ones (edit distance up to 2, swapped letters, look-alike characters like `0/o`, `1/l`, `rn/m`). A built-in list is used by default, and `southea update-popular` refreshes it with the 5000 most downloaded PyPI projects. |
| `integrity` | Re-hashes installed files and compares them with the hashes pip wrote to each package's `RECORD` file. Flags code that changed after installation. |

Extra tools around those checks:

- `southea inspect` examines a wheel, sdist or source folder **before** you install it.
- Reads `requirements.txt`, `Pipfile.lock`, `poetry.lock` and `uv.lock`.
- Can scan another virtualenv without activating it.
- Baselines, per-rule ignores and a config file, so it stays usable on large projects.
- JSON and SARIF output for CI and GitHub code scanning.

## Install

```bash
pip install southea
```

From source:

```bash
pip install git+https://github.com/arraynothere/southea.git
```

Check it works:

```bash
southea --version
python -m southea --version
```

## Quick start

Scan the environment you are in:

```bash
southea
```

Scan a project's dependency file and fail the build on anything high or worse:

```bash
southea scan -r requirements.txt --fail-on high
```

Look inside a package before installing it:

```bash
pip download somepackage --no-deps -d dl
southea inspect dl/somepackage-1.0-py3-none-any.whl
```

Use it from Python:

```python
import southea

report = southea.scan()
report.show()

if not report.is_safe(fail_on="high"):
    raise SystemExit("suspicious dependencies found")
```

## Command line

```
southea [command] [options]
```

Running `southea` with no command is the same as `southea scan`.

| Command | Purpose |
|---|---|
| `scan` | Scan installed packages, or the packages in a requirements/lock file. |
| `inspect TARGET` | Inspect a `.whl`, `.tar.gz`, `.zip` or a directory without installing or executing anything. |
| `baseline` | Save the current findings so later scans only report new ones. |
| `update-popular` | Download the popular package list used for typosquat checks. |

### `scan` options

| Option | Description |
|---|---|
| `-r, --requirements FILE` | Read packages from `requirements.txt`, `Pipfile.lock`, `poetry.lock` or `uv.lock` instead of the environment. Pinned versions (`==`) are checked against OSV. Unpinned names use the installed version when there is one. |
| `--site-packages DIR [DIR ...]` | Scan these site-packages folders (for example another venv) instead of the current interpreter. |
| `--ignore PKG [PKG ...]` | Skip these packages. |
| `--no-integrity` | Skip the `RECORD` hash check. |

### Options shared by `scan`, `inspect` and `baseline`

| Option | Description |
|---|---|
| `--offline` | Skip the OSV lookup. |
| `--no-osv`, `--no-static`, `--no-typosquat` | Turn a single check off. |
| `--min-severity LEVEL` | Show findings at or above `info`, `low`, `medium`, `high` or `critical`. Default `medium`. |
| `--fail-on LEVEL` | Exit with code 1 when a finding reaches this level. Default `high`. |
| `--ignore-rule RULE [RULE ...]` | Skip these [rule ids](#rules). |
| `--baseline FILE` | Hide findings that are recorded in this baseline. |
| `--config FILE` | Use this config file instead of auto-detecting one. |
| `--format text\|json\|sarif` | Output format. `--json` is a shortcut for `--format json`. |
| `-o, --output FILE` | Write the report to a file. |
| `--timeout SECONDS` | Network timeout. Default 20. |
| `--no-color`, `-q, --quiet` | No colors, no progress messages. |

### `baseline` options

| Option | Description |
|---|---|
| `--baseline-out FILE` | Where to write the baseline. Default `.southea-baseline.json`. |

The baseline command also accepts `-r`, `--ignore`, `--site-packages` and `--no-integrity` like `scan`, and records everything from `low` upward unless you pass `--min-severity`.

### `update-popular` options

| Option | Description |
|---|---|
| `--limit N` | How many names to keep. Default 5000. |
| `--timeout SECONDS` | Network timeout. |

### Examples

```bash
# Machine-readable output
southea scan --format json -o report.json

# SARIF for GitHub code scanning
southea scan --format sarif -o southea.sarif

# Scan a virtualenv you are not inside of
southea scan --site-packages .venv/lib/python3.12/site-packages

# Windows virtualenv
southea scan --site-packages .venv\Lib\site-packages

# Only care about critical findings, ignore one internal package
southea scan --min-severity critical --ignore our-internal-lib

# Check a source tree for the same patterns
southea inspect ./src

# Work without a network connection
southea scan --offline
```

## Python API

Everything below is importable from `southea`.

### `southea.scan(...)`

```python
report = southea.scan(
    requirements=None,        # path to requirements.txt / Pipfile.lock / poetry.lock / uv.lock
    use_osv=True,
    use_static=True,
    use_typosquat=True,
    use_integrity=True,
    offline=False,            # True skips the OSV lookup
    site_paths=(),            # scan these site-packages folders instead of sys.path
    min_severity="medium",    # info | low | medium | high | critical
    ignore=(),                # package names to skip
    ignore_rules=(),          # rule ids to skip
    baseline=None,            # path to a baseline file, or a set of fingerprints
    extra_popular=(),         # extra names to protect against typosquatting
    timeout=20.0,
    progress=None,            # callable that receives progress strings
)
```

### `southea.inspect(target, ...)`

Takes a wheel, sdist, zip or directory. Archives are read in memory, nothing is extracted.

```python
report = southea.inspect("dl/somepackage-1.0-py3-none-any.whl")
report = southea.inspect("./src", use_osv=False)
```

It accepts the same keyword arguments as `scan`, except `requirements`, `site_paths`, `ignore` and `use_integrity`.

### `Report`

| Member | Description |
|---|---|
| `report.findings` | List of `Finding`, sorted by severity. |
| `report.packages` | The packages that were checked. |
| `report.max_severity` | Highest severity found, or `None`. |
| `report.is_safe(fail_on="high")` | `True` if nothing reaches `fail_on`. |
| `report.complete` | `False` if a check could not run, for example OSV was unreachable. Do not treat an incomplete report as clean. |
| `report.errors`, `report.notes` | Failed checks and informational messages. |
| `report.suppressed` | Number of findings hidden by a baseline. |
| `report.show()` | Print the text report. |
| `report.to_dict()`, `report.to_json()`, `report.to_sarif()` | Export. |

### `Finding`

```python
for f in report.findings:
    print(f.severity, f.package, f.version, f.rule, f.title)
    print(f.detail, f.location, f.references, f.fingerprint())
```

| Field | Description |
|---|---|
| `check` | `osv`, `static`, `typosquat` or `integrity` |
| `rule` | Rule id, see [Rules](#rules) |
| `severity` | `info`, `low`, `medium`, `high` or `critical` |
| `package`, `version` | The affected package |
| `title`, `detail` | Human-readable description |
| `location` | `path:line` inside the package, when there is one |
| `references` | Links, for example the OSV advisory |
| `fingerprint()` | Stable id used by baselines |

### Other functions

```python
southea.check_typosquat("reqeusts")
# ('medium', 'requests', 'one character added, removed, changed or swapped', 'near-name')

southea.check_typosquat("requests")
# None

southea.update_popular(limit=5000)   # refresh the cached popular-package list
```

### Example: gate an application start-up

```python
import sys
import southea

report = southea.scan(offline=True, min_severity="high")
if not report.is_safe("high"):
    for f in report.findings:
        print(f"{f.package} {f.version}: {f.title}", file=sys.stderr)
    sys.exit(1)
```

### JSON output

```json
{
  "packages": [{"name": "evilpkg", "version": "1.0", "source": "installed"}],
  "findings": [
    {
      "check": "static",
      "rule": "obfuscated-exec",
      "severity": "high",
      "package": "evilpkg",
      "version": "1.0",
      "title": "Executes decoded or decompressed data (common obfuscation pattern)",
      "detail": "1 occurrence(s). e.g. evilpkg/__init__.py:2 | exec() on decoded data",
      "location": "evilpkg/__init__.py:2",
      "references": [],
      "fingerprint": "..."
    }
  ],
  "errors": [],
  "notes": [],
  "checks_run": ["typosquat", "static", "integrity"],
  "max_severity": "high",
  "complete": true
}
```

## Rules

Use rule ids with `--ignore-rule`, `ignore_rules` in the config, or in the Python API.

| Rule | Check | Severity | Triggers when |
|---|---|---|---|
| `osv-malware` | osv | critical | OSV lists the exact version as malicious (`MAL-*`). |
| `osv-vuln` | osv | from the advisory (default medium) | OSV lists a known vulnerability for the exact version. |
| `obfuscated-exec` | static | high | `exec`/`eval` receives data that was base64/zlib/hex-decoded or loaded with `marshal`. |
| `blob-exec` | static | high | A file has a long encoded string and also runs dynamic code. |
| `pth-exec` | static | high | A `.pth` file has an `import` line that runs `exec`, `eval`, `subprocess`, sockets and similar. |
| `setup-net-exec` | static | high | A `setup.py` uses the network and also runs commands or dynamic code. |
| `sensitive` | static | low / medium / high | Code mentions SSH keys, cloud credentials, wallets or browser data. High needs three or more such strings plus network code. |
| `hardcoded-ip` | static | medium | A socket connects to a hard-coded public IP address. |
| `ip-url` | static | medium | A string contains a URL with a public IP address. |
| `blob` | static | medium | A string of 200+ base64-like characters. |
| `pyc-only` | static | medium | A `.pyc` file ships without a matching `.py` file. |
| `dynamic-exec` | static | low | `exec`/`eval` on a non-constant value. |
| `process` | static | low | `subprocess.*`, `os.system`, `os.popen`. |
| `marshal` | static | low | `marshal.loads`. |
| `dyn-import` | static | low | `__import__` with a non-literal name. |
| `getattr-builtins` | static | low | `getattr(__builtins__, <non-literal>)`. |
| `record-mismatch-code` | integrity | high | A `.py` or `.pth` file no longer matches its `RECORD` hash. |
| `record-mismatch-binary` | integrity | medium | A `.so`, `.pyd`, `.dll` or `.dylib` file no longer matches. |
| `record-mismatch` | integrity | medium | Any other file no longer matches. |
| `record-missing` | integrity | low | A file listed in `RECORD` is gone. |
| `lookalike` | typosquat | high | Name matches a popular package after folding `0/o`, `1/l`, `3/e`, `5/s`, `rn/m`, `vv/w`. |
| `near-name` | typosquat | medium / low | Name is one edit (medium, 5+ characters) or two edits (low, 8+ characters) from a popular name. |

Typosquat findings are one level lower when the similar name is not in the built-in list or the top 1000 downloaded projects.

The default `--min-severity medium` hides the low rules because many legitimate packages use `subprocess` or `exec`. Use `--min-severity low` to see everything.

## Configuration

southea reads `.southea.json` from the current directory. On Python 3.11 and newer it also reads `[tool.southea]` from `pyproject.toml`. Command line options override the file.

`.southea.json`:

```json
{
  "ignore": ["our-internal-lib"],
  "ignore_rules": ["dynamic-exec", "process"],
  "min_severity": "medium",
  "fail_on": "high",
  "extra_popular": ["acme-utils"],
  "baseline": ".southea-baseline.json",
  "offline": false
}
```

`pyproject.toml`:

```toml
[tool.southea]
ignore = ["our-internal-lib"]
fail_on = "high"
```

Unknown keys are an error, so typos do not silently disable a setting.

## Baselines

On an existing project you will probably get findings you have already looked at. Record them once, then only new findings are reported:

```bash
southea baseline                      # writes .southea-baseline.json
southea scan --baseline .southea-baseline.json
```

Commit the baseline file. A finding comes back if the package version or the finding itself changes. Line numbers are not part of the fingerprint, so code moving around inside a package does not resurface old findings.

## Using it in CI

GitHub Actions, with results in the Security tab:

```yaml
name: dependency-scan
on:
  push:
  pull_request:
  schedule:
    - cron: "0 6 * * 1"

jobs:
  southea:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install -r requirements.txt southea
      - run: southea scan --format sarif -o southea.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: southea.sarif
```

Install the dependencies first. The static and integrity checks read installed files, so a scan with `-r` on a machine that has not installed the packages can only run the OSV and name checks.

For stricter installs, combine southea with pip's hash checking:

```bash
pip install --require-hashes -r requirements.txt
```

## Output formats and exit codes

| Format | Use |
|---|---|
| `text` | Terminal. Colors are used only when the output is a terminal. `NO_COLOR` is respected. |
| `json` | Scripts and dashboards. |
| `sarif` | GitHub code scanning and other SARIF viewers. Findings point at the requirements file (or `requirements.txt` when scanning an environment). |

| Exit code | Meaning |
|---|---|
| `0` | No finding reached `--fail-on`, and every check ran. |
| `1` | At least one finding reached `--fail-on`. |
| `2` | Nothing reached `--fail-on`, but a check could not run (for example no network for OSV), or the arguments or config were invalid. |

Exit code 2 exists so a CI job that lost its network connection does not pass as clean.

## Platform notes

**Termux (Android)**

```bash
pkg install python
pip install southea
southea
```

**Windows**

```bat
py -m pip install southea
py -m southea
```

Colors are enabled on Windows 10 and newer terminals, and turned off when the console cannot show them.

**Proxies and certificates.** Network access uses `urllib`, so the standard `HTTPS_PROXY` and `SSL_CERT_FILE` environment variables apply.

**Cache location.** The popular-package list is stored in `$XDG_CACHE_HOME/southea` or `~/.cache/southea` (`%LOCALAPPDATA%\southea` on Windows). Set `SOUTHEA_CACHE` to change it.

**What leaves your machine.** The OSV lookup sends package names and versions to `api.osv.dev`. `update-popular` downloads one JSON file from `hugovk.github.io`. Nothing else is sent. With `--offline` nothing is sent at all.

## Limitations

southea reduces risk. It does not prove a package is safe.

- Static analysis and name matching are heuristics. Expect false positives, for example packages that legitimately run subprocesses or embed binary data, and expect misses.
- OSV only knows about issues that someone has already reported. A new malicious release will not be listed there yet.
- Static analysis reads Python only. Native extensions, payloads downloaded at run time, and obfuscation that avoids the patterns in [Rules](#rules) are not detected. Import aliasing is resolved for simple cases only.
- Files that do not parse (for example Python 2 code), files over 2 MB, and anything past 5000 files in one package are skipped.
- The integrity check compares files with `RECORD`, which is written at install time. An attacker who also rewrites `RECORD` is not caught. Packages patched by a Linux distribution, repaired with tools like `patchelf`, or installed in editable mode can show mismatches. Use `--no-integrity` or `--ignore-rule` for those.
- Name matching uses spelling only. It does not look at download counts, release history or maintainers.
- southea does not resolve dependencies. Entries without an exact version are not looked up on OSV unless the package is installed.
- southea does not scan its own source, because that source contains the patterns it searches for.

Treat a clean report as one input. Pin and hash your dependencies, review new ones, and keep a private index or mirror for sensitive builds.

## Development

```bash
git clone https://github.com/arraynothere/southea.git
cd southea
pip install -e .
python -m unittest discover -s tests -t .
```

Layout:

```
southea/
  cli.py          command line interface
  core.py         scan() and inspect()
  collector.py    installed packages, requirements and lock file parsers
  osv.py          OSV.dev client
  static.py       AST analysis and archive/directory readers
  integrity.py    RECORD hash verification
  typosquat.py    name similarity and popular-package cache
  baseline.py     baseline files
  config.py       .southea.json / pyproject.toml settings
  report.py       text and SARIF output
  models.py       Package, Finding, Report
tests/
```

Pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem in southea itself, see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
