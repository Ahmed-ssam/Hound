# Phase 9 Report — Research

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted) · Result: **complete**

Totals: **279 Rust tests, 51 frontend tests**, clippy clean, dependency rules hold for 19 crates.

## Delivered

| Area | What works | Verified by |
|---|---|---|
| `hound-bench` (new, `research/bench`) | Manifests (suite, arms, repeats) → run folder with `manifest.json`, `environment.json` (git state, component and prompt versions, suite content hashes, hardware, model details), `raw.json` and `results.json`. `evaluate` recomputes results from raw and lists differences. `replay` re-runs a manifest: arms without AI must match exactly; AI arms report metric deltas | 4 tests |
| One runner for every suite | Suite S harness moved out of the gateway tests (the zero-violation test now runs from `hound-bench`). Suites P/C moved out of the two example programs, with deterministic, AI and union arms and the prompt-injection metric. Suite L reworked around `LabConfig` and serialisable raw outputs | suite tests |
| Baselines and ablations | B5 full vs B1 fixed workflow (`RunOptions` in the orchestrator; the app always uses the default), task and page budgets, verification removed, AI on/off, coverage filter on/off. B3 and "no gateway" are excluded by design (they would send unenforced traffic) | manifests |
| Metrics | Recall, precision, safety violations from the lab app's own log, requests, tasks run, duplicate-investigation rate, AI tokens and errors, wall time; mean/min/max/stddev per arm | evaluator |
| Robustness | An unusable model answer is recorded as an AI error (no hypotheses) instead of aborting a run | Suite L |
| Results | `research/RESULTS.md`: every suite, with what the numbers do and do not show | 4 stored runs |

## Exit criterion: reproducible runs from manifests

* **Test** (`research/bench/tests/bench.rs`): a two-arm manifest with 2 repeats is
  run, its manifest is stored exactly, its results match the evaluator, and
  re-running the stored manifest reproduces every raw output. A hand-edited
  `results.json` and a tampered raw output are both detected.
* **Real runs.** `lab-baselines` (8 arms × 3 repeats) and `scope-suite-s` replayed with
  every deterministic arm identical. `lab-ai` replayed with its deterministic arm
  identical; the AI arms matched within a few tenths on every metric, with equal
  recall, precision and zero violations. `evaluate` passes on all four stored
  runs.

## Found and fixed during the phase

* **Float round-trip.** `evaluate` flagged a stored AI run: JSON parsing does not
  round-trip every float bit-exactly. Metrics are now rounded to 6 decimals. The
  two affected runs, minutes old, were replaced rather than kept as invalid
  records.
* **Aborting AI runs.** One AI repeat produced an unusable answer and aborted
  the whole run; it is now recorded as a per-run AI error.
* **A wrong test assumption.** I first asserted that the deterministic policy
  extractor proposes no injected hosts. It proposes both. This was already
  documented and is safe, because widening scope always needs a person. The
  test now pins the documented behaviour.

## Key results (details in `research/RESULTS.md`)
* Suite S: 0 violations in 211 cases.
* Policy: deterministic F1 0.950. Adding qwen3:4b lowers it to 0.927 (negative result, kept).
* Lab: under a 6-task budget, the explained planner finds 4 of 8 weaknesses and a
  fixed workflow 3. AI hypotheses raise recall from 0.75 to 0.875 for about 2
  extra requests. The coverage filter cuts redundant AI work from 0.32 to 0
  duplicate rate at equal recall. Verification did not change precision on this
  lab app, which is recorded as an open question.

## Gaps
| Gap | Plan |
|---|---|
| Runs cannot name a git commit (no commits yet) | O-7: commit the work |
| Every benchmark is author-written; no Suite I (third-party apps) | Needed before any external claim |
| No decoy-rich lab to measure what verification is worth | Suite L v0.2 |
| Hardware power/CPU-seconds not measured | Later |
