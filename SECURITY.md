# Security policy

HOUND is a security tool, so flaws in HOUND itself matter: above all, anything
that lets traffic bypass the enforcement gateway, widens scope without a
person's acceptance, lets AI authorize or verify, or leaks secrets into the
database, logs, AI requests or reports.

## Reporting a vulnerability

Please report privately, not in a public issue: use the repository's
**Security → Report a vulnerability** (GitHub private vulnerability reporting).
Include the HOUND version, steps to reproduce, and what you expected the
gateway or app to do. Do not include real targets' data.

We aim to acknowledge reports within 7 days. Fixes for gateway bypasses are
released before other work.

## Supported versions

HOUND is pre-alpha; only the latest release receives fixes.

## Scope reminder

Use HOUND only on systems you are explicitly authorized to test. Reports about
using HOUND against systems without authorization are out of scope.
