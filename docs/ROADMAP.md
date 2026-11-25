# Development Roadmap

Every phase ends with: compile · test · review · validate · document. A phase
is not complete until its **exit criteria** are demonstrated by tests.

| Phase | Scope | Exit criteria |
|---|---|---|
| **0 Architecture** | Docs, interfaces, schema, threat model, benchmark plan, repo layout | Documents reviewed; repo structure exists ✅ |
| **1 Desktop foundation** | Cargo workspace; `hound-types`, `hound-store` (migrations), `hound-sysinfo`; Tauri 2 app; React shell with sidebar nav, Welcome, Dashboard, Projects (create/list/archive), Settings; design tokens + logo; CI build on Windows | `cargo test` + `npm test` green; app launches, creates a project, persists across restart; no dead controls (unbuilt screens show an explicit "Phase N" state) |
| **2 Policy intelligence** | Sources (url/file/paste), snapshots, HTML/MD/TXT/PDF parsing, deterministic extractors, AI extractor via router (Ollama + Gemini + OpenAI-compat), review UI with source spans, conflicts, compiler, versions | Suite P/C v0 runs end-to-end and reports metrics; compiler rejects unreviewed widening rules (test) |
| **3 Enforcement** | Grants, gateway decision algorithm, resolver + IP pinning, egress, rate buckets, hash-chained audit, gateway simulator UI | **Zero violations on suite S**; property tests pass; audit verify detects tampering |
| **4 Surface discovery** | Passive fetch + bounded crawl workers, normalization, dedup, graph store, incremental deltas, Surface Explorer | Crawl of lab app stays in scope; dedup tests; 5k-node graph renders interactively |
| **5 Hunt planner** | Task model, scoring with explanations, budgets, scheduler, cancellation tree, Hunt Control + Live Investigation | Cancellation leaves zero running tasks (test); every task shows an explanation |
| **6 Controlled workers** | Header/config/metadata analysis, benign probes (T3), lab integration | Workers pass gateway tests; lab runs reproducible |
| **7 Evidence & verification** | Evidence store, provenance, correlation, deterministic verification rules, finding lifecycle, reports (MD/HTML/JSON/PDF) | DB constraint + tests prove AI-only cannot verify; report export scrubs canary secrets |
| **8 Advanced investigation** | Multi-step contextual analysis, AI hypotheses (lab-first) | Evaluated on suite L before enabling outside lab |
| **9 Research** | Baselines, ablations, metrics, manifests | Reproducible runs from manifests |
| **10 Release** | NSIS/MSI installer, GitHub Releases, checksums, attestations, docs, polish | Clean-machine install test on Windows 10/11 |
