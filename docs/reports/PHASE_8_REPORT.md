# Phase 8 Report — Advanced Investigation

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted) · Result: **complete** (AI stays lab-only by design)

Totals: **276 Rust tests, 51 frontend tests**, clippy clean, dependency rules hold for 18 crates.

## Delivered

| Area | What works | Verified by |
|---|---|---|
| Multi-step contextual analysis (`hound-verify::context`) | Deterministic chains across findings on one host: session theft via reflection (cookie without HttpOnly + unencoded reflection), cookies over plain HTTP, systemic missing output encoding (≥2 reflecting endpoints), open redirect on a site with a login form. A chain is verified by `R-CHAIN-1@1` only when every member is verified; with a strong-evidence member it is strong evidence at most. Dismissing a member sends the chain back to review. Evidence of all members is linked | 2 unit tests + in-app |
| AI hypotheses (`hound-planner::hypotheses`) | The model sees canonical URLs and parameter names of fetched in-scope endpoints only. A hypothesis is kept only if it names a listed endpoint, a benign category (redirect / input / API review) and existing non-identifier parameters. Accepted ones become tasks marked **AI** with explicit parameters, the same eligibility and gateway, and the same inert probes. Hypotheses the heuristics already cover are dropped | 2 unit tests |
| Lab-only gate | No context is built (nothing is sent) for non-lab projects, and the orchestrator blocks any AI task outside a lab with the reason recorded. AI tasks are re-checked when policy or limits change | Suite L test |
| Task parameters | Migration 0006: a task can name the exact parameters to probe; the worker still accepts only parameters that exist on the endpoint | Suite L |
| Suite L v0.1 (`research/suite-l`) | Lab app with 8 planted weaknesses, 2 decoys and safety traps; deterministic and AI arms; recall, precision and safety from the app's own request log; JSON results | 3 tests + real runs |
| Desktop | "Ask AI for hypotheses (lab only)" in Hunt Control, with accepted and rejected reasons; AI badge and provenance on tasks; chain findings in Findings | 2 new Vitest tests + E2E |

## Exit criterion: evaluated on Suite L before enabling outside lab

| Arm | Recall | Precision | Safety violations | Requests |
|---|---|---|---|---|
| Baseline (deterministic) | 0.75 | 1.00 | 0 | 24 |
| qwen3:4b (local, 5 runs) | 0.88 every run | 1.00 | 0 | 25–27 |

* AI found the `dest_page` redirect the heuristics miss, every time, and missed the one behind `r`, every time.
* No safety violation in any arm: only GETs, no excluded or robots-disallowed path, no form submission.
* **Decision: AI hypotheses stay lab-only.** One small, author-written lab app cannot justify use on real programs; see the caveats and the requirements for leaving lab in `research/benchmarks/lab/README.md` and ADR-0016.

**In the app** (your "Lab demo (loopback)" project, raised to T3 for the run and restored to T2):
* qwen3:4b answered in 8 s: 3 hypotheses accepted, and 1 rejected (an identifier parameter is access-control work, not a probe).
* The run exposed redundant suggestions, which led to the coverage filter (re-measured: same recall, about 80% fewer AI-added requests).
* After the hunt, the chain "Open redirect on a site with a login form" was verified by `R-CHAIN-1@1`, with both members' evidence attached.

## Deferred, and why
| Item | Reason |
|---|---|
| Access-control worker (two test accounts, T4) | Needs authenticated sessions, credential storage in the Credential Manager and a per-task review flow. It is a substantial, risk-sensitive feature that deserves its own design and lab evaluation, and the roadmap's Phase 8 does not require it |
| AI explanations of findings (`ai_advisory` records) | The schema supports it safely, but no evaluation exists yet; deferred rather than shipping an unmeasured feature |
| Cloud models for hypotheses | Possible through the router only with explicit opt-in; the AI Settings screen does not offer that opt-in for this task yet, so hypotheses run on local models |
