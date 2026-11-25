# Phase 3 Report — Enforcement

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted) · Result: **complete — exit criterion met (suite S: 0 violations)**

## Delivered

| Area | What works | Verified by |
|---|---|---|
| `hound-scope` (new) | Shared target/URL canonicalization and matching; Public Suffix List (`psl`); explicit-port rule for inclusions; broad exclusion paths; malformed input fails closed | 12 unit tests + suite S |
| Authorization grants | Draft → attest & activate against the active policy version (explicit confirmation) → revoke / expire; one active grant per project; widening policy → re-attestation | 4 store tests + E2E in the app |
| `hound-gateway` (new) | 11-step deterministic decision procedure; sealed `Permit`; DNS via injectable resolver with every answer classified (IPv4-mapped/NAT64/6to4 unwrapped); lab-only internal addresses; per-site token buckets; daily budget; risk tiers; kill switch; every decision audited | 7 unit tests + suite S (207 cases) |
| Audit log | Hash-chained `enforcement_decisions`; verification detects edits, consistent rewrites and deletions; query values and pre-parse credentials redacted | 2 tests + E2E "Verify chain" |
| `hound-egress` (new) | The only target client: permit required; re-checks kill switch, policy version and authorization right before connecting; IP pinning; no redirects; 2 MB body cap; `Set-Cookie` redaction; forbidden caller headers (`Host`, …) | 4 tests incl. a real loopback server |
| UI | Projects → Authorization panel (attest/activate, revoke, record new, max risk tier); new Enforcement screen (gateway simulator, kill switch, audit log with verification) | 6 new Vitest tests + E2E |
| Dependency rules | Gateway links no HTTP client, no AI, no policy engine; scope crate is pure; egress cannot link AI/policy | `check-deps.mjs` (10 crates) |

Totals: **177 Rust tests, 32 frontend tests**, clippy `-D warnings` clean.

## HOUND-Bench suite S

207 author-written adversarial and control cases (see research/benchmarks/scope/README.md).
First run: **1 violation** (a URL with a trailing newline was trimmed and allowed). Fixed in code → **0 violations, 0 false blocks, 0 mismatches.**

## End-to-end in the running app

1. Activated the Acme project's draft authorization: the button stays disabled until the attestation box is ticked; the grant records policy `df97adb111e5`.
2. Gateway simulator decisions (real DNS):
   * in-scope `portal.contoso-test.example` → **Suspend** (the reserved `.example` name does not resolve — fail-closed);
   * excluded host → **Block** citing the exclusion rule; unlisted host → **Block**;
   * prohibited category (automated scanning) → **Block** citing the prohibition;
   * `host@evil` URL → **Block** at canonicalization;
   * kill switch engaged → **Suspend**; released afterwards.
3. Audit chain: "Intact: 6 decision(s) verified". `?token=` values were redacted.

## Bugs found and fixed during the phase

* Trailing-newline URL allowed (suite S) → no trimming of request URLs.
* **Privacy:** a URL rejected before canonicalization was stored raw in the audit log, so `user:password@` or `?token=` values could have been persisted → pre-parse targets are now sanitized (unit test added).

## Gaps (honest)

| Gap | Plan |
|---|---|
| No real worker sends traffic yet; egress is exercised only by tests against a loopback server | Phase 4 discovery worker |
| "Unresolved conflict → REQUIRE_REVIEW" and policy IP allow/deny lists not implemented | Add when policies carry IP rules |
| Rate buckets and kill switch are per process and reset on restart | Persist kill switch state if needed in Phase 5 |
| Suite S is author-written with a fake resolver | Add external cases; fuzz URL canonicalization |
| Required header values may contain placeholders (`<your-handle>`) that egress would send literally | Prompt the user to fill placeholders before Phase 4 traffic |
