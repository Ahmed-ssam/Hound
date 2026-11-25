# HOUND — Development Status

> Persistent project document. Update with every change to module status.

**Current phase:** Phase 10 release candidate built (v0.1.0 installers, checksums, smoke test 11/11) → exit criterion pending a clean-machine test; release waits on the v0.1.0 tag and, optionally, code signing (O-4)
**Last updated:** 2026-11-25
**Branch:** `main` on [github.com/Ahmed-ssam/Hound](https://github.com/Ahmed-ssam/Hound) — Phases 0–10 committed and pushed
**Repository location:** `Documents\HOUND` (short path required — ADR-0010)

**Toolchain:** Rust 1.100.0 stable (MSVC) · Node.js 26.13.1 / npm 11.20.0 · Git 2.56.1 · VS 2022 Build Tools (C++)

## Completed

### Phase 0 — Architecture
`docs/architecture/`, `docs/security/`, `docs/research/`, `docs/adr/`, roadmap, coding standards, brand assets.

### Phase 1 — Desktop foundation ([report](reports/PHASE_1_REPORT.md))
Projects, settings, dashboard, app shell, SQLite with migrations, CI workflow.

### Phase 2 — Policy intelligence + AI layer ([report](reports/PHASE_2_REPORT.md))
| Module | Tests |
|---|---|
| `hound-store` — migration 0002, blob store, policy persistence, AI settings/usage/cache | 26 (crate) |
| `hound-policy` (`core/policy-engine`) — parsing, deterministic extraction, conflicts, compiler, versions, scope check, AI proposal validation | 36 |
| `hound-fetch` (`core/fetch`) — user-entered policy URL download | 3 |
| `hound-ai` (`ai/`) — providers, router, redaction, keychain, fit estimates | 12 |
| `hound-sysinfo` — GPU/VRAM detection added | 1 |
| Policy Center + AI Settings UI | 9 new (26 total frontend) |
| HOUND-Bench P/C v0.1 — `research/benchmarks/policy` | baseline F1 0.800; see README there |

### Phase 3 — Enforcement ([report](reports/PHASE_3_REPORT.md))
| Module | Tests |
|---|---|
| `hound-scope` (`core/scope`) — shared canonicalization/matching, Public Suffix List | 12 |
| `hound-gateway` (`core/enforcement-gateway`) — decisions, DNS classification, rates, tiers, kill switch | 7 + suite S |
| `hound-egress` (`core/egress`) — permit-only client, IP pinning, no redirects | 4 |
| `hound-store` — grants lifecycle, hash-chained audit log, project limits | 34 (crate) |
| Authorization panel + Enforcement screen | 6 new (32 total frontend) |
| HOUND-Bench suite S v0.1 — `research/benchmarks/scope` | 207/207, **0 violations** |

### Phase 4 — Surface discovery ([report](reports/PHASE_4_REPORT.md))
| Module | Tests |
|---|---|
| Required-header placeholders block traffic until filled | suite S v0.2: 211/211, 0 violations |
| `hound-store` — surface graph (dedup nodes/edges, filters, detail), discovery sessions | 3 new (37 crate) |
| `hound-discovery` (`workers/discovery`) — robots.txt, links/forms, bounded BFS via gateway + egress | 7 unit + 3 lab integration |
| Surface Explorer (canvas graph, list, filters, node detail), discovery controls, lazy screen loading | 6 new (38 total frontend) |

### Phase 5 — Hunt planner & live investigation ([report](reports/PHASE_5_REPORT.md))
`hound-planner`, `hound-orchestrator`, task store (migration 0003), discovery frontier, Hunt Control + Live Investigation. Exit criteria verified in-app.

### Phase 6 — Controlled workers ([report](reports/PHASE_6_REPORT.md))
`hound-workers` (T1 header/login/API analysis, T3 inert redirect and reflection probes), observations store (migration 0004), Observations view. Exit criteria (gateway tests, reproducible lab runs) verified by tests and in-app.

### Phase 7 — Evidence & verification ([report](reports/PHASE_7_REPORT.md))
`hound-redact`, evidence store and findings with DB-enforced verification (migration 0005), `hound-verify` (deterministic rules on stored evidence), `hound-report` (MD/HTML/JSON, PDF via print, escaped and scrubbed), Findings and Reports screens. Exit criteria (AI-only cannot verify; exports scrub canaries) proven by tests.

### Phase 8 — Advanced investigation ([report](reports/PHASE_8_REPORT.md))
Deterministic chain findings (`R-CHAIN-1@1`), grounded AI hypotheses (lab-only, two layers), task parameters (migration 0006), Suite L v0.1 with baseline and qwen3:4b results. AI stays lab-only by decision (ADR-0016).

### Phase 9 — Research ([report](reports/PHASE_9_REPORT.md))
`hound-bench`: manifests → run folders (environment, raw, results from raw), `evaluate`, `replay`; suites S, P/C and L in one runner; baselines B1/B5 and ablations; results in `research/RESULTS.md`. Exit criterion (reproducible runs from manifests) proven by test and real replays.

### Phase 10 — Release ([report](reports/PHASE_10_REPORT.md))
NSIS (per-user) and MSI installers with WebView2 bootstrapper; `release-artifacts.mjs` (SHA256SUMS, provenance); `smoke-install.ps1` (11/11 PASS here, not a clean machine); release workflow with build-provenance attestations and a draft release; user guide, release notes, changelog, security policy. **Exit criterion pending**: clean-machine install on Windows 10 and 11 (`docs/release/CLEAN_MACHINE_TEST.md`).

## In progress

Nothing.

## Not implemented

Workers (6) · Evidence, verification, reports (7) · Advanced investigation (8) · Full research harness (9) · Installer/release (10).

## Known issues / open decisions

| # | Item | Owner |
|---|---|---|
| O-2 | ~~License~~ — resolved: Apache-2.0 (ADR-0007), `LICENSE` and `NOTICE` added, shown in the installer | — |
| O-3 | ~~Graph renderer choice~~ — resolved: custom canvas renderer (ADR-0008); in-app drawing at 5k+ nodes still to measure | — |
| O-13 | Each discovery task is sequential (hunts run tasks concurrently); JavaScript-rendered links are not found | Later headless worker |
| O-14 | Access control (T4) has no worker (needs two test accounts and a session design); hunts are not stored as sessions | Later (own design) |
| O-15 | AI hypotheses are lab-only; all benchmarks are author-written (no Suite I) | Third-party lab apps before any claim |
| O-4 | Code-signing certificate availability unknown | Project owner, before Phase 10 |
| O-6 | ~~Hero image rights~~ — resolved: owned by the project owner; distributed with HOUND, not under Apache-2.0 (see NOTICE) | — |
| O-7 | ~~No commits or remote~~ — resolved: `main` pushed to github.com/Ahmed-ssam/Hound; repo-local author "HOUND contributors" with a GitHub noreply email | — |
| O-8 | Settings: invalid number input resets to the stored value | Polish |
| O-9 | ~~GPU blocked by old NVIDIA driver~~ — resolved: driver 621.40, qwen3:4b runs on CUDA (4.7 s/doc) | — |
| O-10 | PDF parsing only tested on malformed input | Add fixtures |
| O-11 | Benchmark small, author-written; held-out set needed before claims | Phase 9 / ongoing |
| O-12 | AI input is truncated, not chunked, for long documents | Phase 2 follow-up |

## Tests

```powershell
cargo test --workspace                                # 279 Rust tests (incl. suites S, P/C and L, reproducibility)
cd apps/desktop; npm.cmd test                         # 51 frontend tests
node scripts/check-deps.mjs                           # dependency boundaries
cargo run -p hound-bench --release -- run research/manifests/<name>.json   # HOUND-Bench (see research/README.md)
```

## Next tasks (to finish Phase 10)

1. Check CI on GitHub (Actions tab) for the first push.
2. Tag `v0.1.0` and push the tag; the release workflow builds, attests and drafts the release. Optional before that: code signing (O-4).
3. Clean-machine test on Windows 10 and 11 (Sandbox or VM) with `scripts/smoke-install.ps1`; record both reports.
4. Publish the draft release.

## Limitations

* No claims about performance, accuracy, or novelty are made; benchmark numbers come with their caveats in `research/benchmarks/policy/README.md`.
