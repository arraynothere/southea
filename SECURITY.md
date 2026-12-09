# Security policy

## Reporting a vulnerability in southea

Please do not open a public issue. Use GitHub's private reporting instead:
**Security tab -> Report a vulnerability** on https://github.com/arraynothere/southea.

Include the version (`southea --version`), what you did, and what you expected to happen.
You can expect a first reply within a few days.

## Scope

In scope: ways to make southea execute code from a scanned package, write outside its cache or output paths, crash on crafted archives, or report a package as clean when its own logic should have flagged it.

Out of scope: malware that avoids the heuristics described under "Limitations" in the README. Those are known limits, though bypass examples are still useful as regular issues.

## Supported versions

Only the latest release receives fixes.
