# Changelog

All notable changes. Versions follow Semantic Versioning; while the version is
0.x, any release may change behaviour.

## [0.1.0] — unreleased (pre-alpha)

First release candidate. Built in phases; each phase has a report in
`docs/reports/`.

### Added
- Auto mode: one guided run (paste the rules, confirm scope and authorization once, then discover/hunt/verify/report automatically) with optional AI-drafted, grounded, review-before-send submissions (migration 0007).
- Desktop app (Tauri 2, Rust core, React) with projects, settings and a dashboard (Phase 1).
- Policy Center: sources, parsing (HTML/Markdown/text/PDF), deterministic and optional AI extraction with source quotes, review, conflicts, compile and activate (Phase 2).
- Enforcement: authorization lifecycle, fail-closed gateway with DNS pinning and rate limits, permit-only egress, kill switch, simulator, hash-chained audit log (Phase 3).
- Surface discovery and the surface graph (Phase 4).
- Explained hunt planning, budgets, cancellation, Hunt Control and Live Investigation (Phase 5).
- Analysis workers: headers, cookies, login forms, APIs; inert T3 probes for redirects and reflection (Phase 6).
- Evidence store, deterministic verification enforced by the database, Findings and Reports with secret scrubbing (Phase 7).
- Chain findings; lab-only, grounded AI hypotheses; Suite L (Phase 8).
- `hound-bench`: manifests, reproducible runs, baselines and ablations (Phase 9).
- Windows installers (per-user NSIS, per-machine MSI) with embedded WebView2 bootstrapper, checksums, provenance record, install smoke test, release workflow with build-provenance attestations (Phase 10).

### Legal
- Licensed under Apache-2.0 (`LICENSE`, `NOTICE`); the NSIS installer shows the license.

### Security
- No secrets in the database, logs, AI requests or reports (redaction at every boundary; AI keys in Windows Credential Manager).
- AI never authorizes requests or verifies findings.
