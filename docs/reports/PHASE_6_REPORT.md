# Phase 6 Report — Controlled Workers

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted) · Result: **complete**

Totals: **237 Rust tests, 44 frontend tests**, clippy clean, dependency rules hold for 14 crates.

## Delivered

| Area | What works | Verified by |
|---|---|---|
| `hound-workers` (new, `workers/analysis`) | **T1 passive:** security headers, cookie flags (names and flags only; values are redacted by egress before analysis), version disclosure, security.txt, login-form review (read, never submitted: TLS, GET passwords, anti-CSRF token, caching), unauthenticated API review with an inert `Origin` (CORS reflection, verbose errors). **T3 benign probes:** redirect handling with an inert `https://hound-canary.invalid/…` URL, and input reflection with an inert marker plus `'"<>`. Probes are GET only, one request per parameter (at most 8 per task), and redirects are never followed. Analysis is pure functions over captured responses | 7 unit tests |
| Observations | Migration 0004 adds an `observations` table: kind, severity, target with query values stripped, evidence (allowing gateway decision ids, response hash, redacted excerpt), deduplicated per target | store test |
| Planner | Header, login and API review plus redirect and input probes are now executable. POST forms are planned but deferred with the reason ("maps it but does not submit it"). Access control stays deferred: it needs two test accounts (Phase 8). Every category declares automated scanning, so a policy banning it blocks every task. The parameter heuristics moved to `hound-types`, so the planner and the workers classify parameters identically | planner tests |
| Orchestrator | Runs analysis tasks next to discovery. A gateway suspension marks the task blocked (re-plannable). A task whose every request was denied is blocked, not "succeeded" | orchestrator tests |
| Desktop | `observations_list` and `task_observations` commands. Hunt Control has a Tasks/Observations switch with a severity filter and expandable evidence (excerpt, HTTP status, gateway decision), the task panel lists the task's own observations, and the Run card explains T3 opt-in | 2 new Vitest tests + E2E |

## Exit criteria

**Workers pass gateway tests** (`core/orchestrator/tests/workers_lab.rs`, against a deliberately weak loopback app that logs every request):
* The full run finds every planted weakness. Encoded reflection is *not* flagged as unencoded.
* What the app received: only GETs, nothing under the excluded `/admin/`, no form submission, exactly one probe per parameter, and the cookie value never echoed back.
* Every observation's evidence points at **allow** decisions in the hash-chained audit log, and the chain verifies.
* **Gateway alone stops workers when the planner is bypassed:** run directly at project limit T2, redirect and input probes are denied with zero requests sent. With the kill switch on, the worker stops with zero requests. With a policy that bans automated scanning, every task is blocked and a forced run sends nothing.

**Lab runs reproducible:** two complete runs (discovery → plan → hunt) on fresh databases and different ports produce identical observation sets and identical request sets. Probe markers come from the path, not the host or time.

**In the app** (loopback lab, project raised to T3 for the run, then restored to T2): 59 tasks succeeded in 69 s. Observations included a plain-HTTP login (high), an open redirect via `next` (high, `Location` header shown, not followed), unencoded reflection of `q` (medium), and missing CSP / framing / nosniff / Referrer-Policy and security.txt. The lab log showed only GETs, nothing under `/admin` or `/private`, and the POST forms were never submitted.

## Decisions
* **Observations, not findings.** Workers produce signals with evidence. Turning one into a finding needs Phase 7's deterministic verification; AI cannot create observations.
* **Inert canaries only.** `.invalid` can never resolve (RFC 6761) and `hnd…'"<>` cannot execute anywhere, so a probe cannot harm the target or a third party even if reflected or followed.
* **Every category counts as automated scanning** (fail closed): one automated GET is still an automated tool.

## Gaps
| Gap | Plan |
|---|---|
| Access control (T4) has no worker; it needs two authorized test accounts | Phase 8 |
| Response bodies are not stored, only hashes and short redacted excerpts | Evidence store, Phase 7 |
| HTML context detection for reflection is coarse (inside `<script>` or not) | Refine in Phase 7 verification rules |
| Hunts are still not stored as sessions | Later |
| Only loopback lab apps tested | Needs a program you are authorized to test |
