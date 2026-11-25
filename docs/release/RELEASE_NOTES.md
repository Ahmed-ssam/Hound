# HOUND 0.1.0 (pre-alpha)

First public build of HOUND, a desktop app for **authorized** web security
investigation in which every request is decided by an independent, fail-closed
gateway.

## What it does
* Turns a program policy into reviewable, enforceable rules (scope, exclusions,
  prohibited test types, rate limits, required headers).
* Records your authorization and enforces it, together with the policy, on
  every request: kill switch, request simulator, hash-chained audit log.
* Discovers the in-scope surface (robots.txt honoured; out-of-scope links
  never requested; forms never submitted).
* Plans an investigation with an explanation for every task, and runs it with
  budgets and cancellation.
* Analyses headers, cookies, login forms and APIs, and runs inert probes for
  open redirects and reflected input (opt-in tier T3).
* Keeps evidence, verifies findings only by deterministic rules or by you
  (enforced in the database), recognises multi-step chains, and exports
  scrubbed reports (Markdown, HTML, JSON, PDF via print).
* Optional local AI (Ollama) for policy proposals and lab-only hypotheses;
  never used to authorize or verify.

## Verify your download
```powershell
Get-FileHash -Algorithm SHA256 .\HOUND_0.1.0_x64-setup.exe
```
Compare with `SHA256SUMS.txt`. Builds from CI also carry GitHub build-provenance
attestations (`gh attestation verify <file> --repo <owner>/<repo>`).

## Known limitations
* Not code-signed: Windows SmartScreen will warn.
* Evaluated only on lab applications written for HOUND; see `research/RESULTS.md`.
* No access-control (T4) testing; no JavaScript-rendered link discovery.
* AI hypotheses are restricted to lab projects.

See `docs/USER_GUIDE.md` to get started and `SECURITY.md` to report a
vulnerability in HOUND itself.
