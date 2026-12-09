# Contributing

Bug reports, false-positive reports and pull requests are welcome.

## Setup

```bash
git clone https://github.com/arraynothere/southea.git
cd southea
pip install -e .
python -m unittest discover -s tests -t .
```

## Ground rules

- No runtime dependencies. southea must work from a plain Python install, including Termux.
- Keep Python 3.9 compatibility (no `match`, no `X | Y` type unions, no `tomllib` without a guard).
- No warnings on any supported Python (3.9 to 3.14). CI runs the tests with `PYTHONWARNINGS=error`, so a deprecated API or an unclosed file fails the build.
- Never import or execute code from a package being scanned. Parse it, read it, hash it.
- Every new rule needs a test in `tests/` and a row in the rules table in the README.
- Keep default severities conservative. A rule that fires on many legitimate packages should be `low`.
- Network failures must be reported (`report.errors`), never turned into a clean result.

## False positives

Open an issue with the package name, version, the rule id, and the file and line from the report. If the package is public, that is usually enough to adjust the rule.

## Pull requests

- One change per pull request.
- Add or update tests and the README when behavior changes.
- Add a line to `CHANGELOG.md`.
