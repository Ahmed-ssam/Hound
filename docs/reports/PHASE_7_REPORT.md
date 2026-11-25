# Phase 7 Report — Evidence & Verification

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted) · Result: **complete**

Totals: **267 Rust tests, 49 frontend tests**, clippy clean, dependency rules hold for 17 crates.

## Delivered

| Area | What works | Verified by |
|---|---|---|
| `hound-redact` (new) | One scrubber for AI requests, evidence and reports: private keys, JWTs, Authorization headers, cookie values (names and flags kept), cloud/GitHub/Slack/Google/OpenAI-style keys, `password=`/`api_key=`-style secrets, emails, long random tokens. `hound-ai` now uses it | 3 unit tests (canary list) |
| Evidence store | Migration 0005. Workers save the HTTP exchange behind every observation: capped at 64 KB, scrubbed, stored as a content-addressed blob, linked to the gateway decision that allowed it | store test |
| Findings + DB guard | Findings, evidence links and an **append-only** verification history. Triggers refuse `verified` unless the latest record is deterministic or manual; findings cannot be inserted as verified; AI-advisory records cannot verify (CHECK); manual means a person and deterministic means the system (CHECK) | 4 store tests |
| `hound-verify` (new) | Correlates observations into findings and links evidence. Versioned rules are pure functions over the stored exchange, with no new requests. **Verified:** `R-REDIRECT-1@1` (canary in the request and in a 3xx `Location`), `R-CORS-1@1` (probe Origin reflected), `R-AUTH-1@1` (password form over HTTP), `R-HEADER-1@1` (header, cookie and transport facts). **Strong evidence only:** `R-REFLECT-1@1` (unencoded reflection; no browser, so never auto-verified). Rules never touch findings a person settled. Manual verify / dismiss requires a note | 5 unit tests + lab test |
| `hound-report` (new) | Markdown, HTML and JSON from one model; PDF by printing the HTML preview. Target-controlled text is escaped (HTML entities; Markdown escaping plus longer code fences); the HTML report carries its own `default-src 'none'` CSP. False positives are counted, never listed. The whole output is scrubbed again on export | 2 integration tests |
| Re-run analysis | Finished header, login, API and probe tasks can be queued again (re-test after a fix); the planner re-checks eligibility, and tasks it no longer proposes are skipped | lab test |
| Desktop | Findings screen: groups by state; evidence shown as text with its gateway decision and secrets-removed count; verification history (rule id or "by you"); verify, false positive, close and re-open, each with a note. Reports screen: options, preview (sandboxed frame, scripts off), export to the reports folder, open folder, print / save as PDF. Findings sync automatically when a hunt ends | 5 new Vitest tests + E2E |

## Exit criteria

**AI alone cannot verify — proven at the database layer** (`core/store/src/findings.rs` tests). A direct `UPDATE … SET state='verified'` with no record fails. An `ai_advisory → verified` record fails its CHECK. After an AI-advisory record to another state, a direct UPDATE to verified still fails because the latest record is not a deterministic or manual verification. A system-actor "manual" record fails. Records cannot be updated or deleted. The store path (`transition_finding` with `AiAdvisory`) fails atomically, leaving no partial record.

**Report export scrubs canary secrets** (`core/report/tests/report.rs`). Canaries were planted in:
* evidence (Authorization header, cookie value);
* a finding description (API key, AWS key);
* a person's verification note (JWT, `password=`, email).

None appear in the Markdown, HTML or JSON export, the scrubbed JSON still parses, and a `<script>` in the evidence stays escaped text.

**End to end** (`workers_lab.rs`, plus the app against the loopback lab with T3 raised for the run and then restored to T2):
* Hunt end → automatic sync. Verified: open redirect and plain-HTTP login (high); missing CSP, framing and plain-HTTP transport (low). Strong evidence: unencoded reflection (medium).
* The redirect's history reads `Suspected → Verified by rule R-REDIRECT-1@1` and names the gateway decision.
* The exported HTML report lists 6 findings, renders in a script-less sandbox, and was written to `%APPDATA%\io.github.hound.desktop\reports\`.

## Decisions
* **Verify on stored evidence, never by re-sending.** Verification is reproducible from what was captured and cannot generate traffic.
* **Reflection is never auto-verified.** Without running a browser, script execution cannot be confirmed; it stays strong evidence until a person verifies it.
* **Scrub twice.** At capture (evidence) and at export (whole report), because people paste things into notes.
* **No AI in Phase 7.** Neither verification nor report drafting uses AI; the schema would refuse an AI verification anyway.

## Gaps
| Gap | Plan |
|---|---|
| Print-to-PDF was not exercised automatically (it opens an OS dialog) | Manual check |
| Evidence is one capped response per observation; no multi-request correlation | Phase 8 |
| No AI-advisory explanations of findings yet (the schema is ready) | Phase 8, lab-first |
| Report branding/templates are fixed | Later |
