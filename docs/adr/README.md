# Architecture Decision Records

Format: Context → Decision → Consequences. Status: Proposed | Accepted | Superseded.

## ADR-0001 — Tauri 2 shell, Rust core as headless library workspace
**Status:** Accepted (2026-11-25)
**Context:** The spec requires Tauri + Rust + React/TS. Benchmarks and tests need the engine without a GUI.
**Decision:** All engine logic lives in `core/*` crates with no Tauri dependency. `apps/desktop/src-tauri` only adapts IPC to the orchestrator.
**Consequences:** Benchmark harness and a future CLI reuse the exact production engine. Slightly more boilerplate in IPC handlers.

## ADR-0002 — Single target-egress client gated by an unforgeable `Permit`
**Status:** Accepted
**Context:** Policy fidelity must not depend on every worker author remembering to call the gateway.
**Decision:** Only `hound-egress` may open connections to targets; it requires a `Permit` that only `hound-gateway` can construct. CI fails if any other crate depends on `reqwest`/`hyper` (except `hound-ai` for infrastructure egress).
**Consequences:** Third-party scanning libraries cannot be dropped in unmodified; that is intended.

## ADR-0003 — Gateway has no AI dependency
**Status:** Accepted
**Decision:** `hound-gateway` must not depend on `hound-ai` (checked in CI). AI influences enforcement only through human-reviewed policy rules.

## ADR-0004 — AI providers in Rust; Python optional and research-only
**Status:** Accepted
**Context:** The spec allows Python for AI/research but forbids requiring users to install Python. Bundling CPython + deps adds ~50–150 MB and a second attack surface.
**Decision:** Provider clients (Ollama, Gemini, OpenAI-compatible) are Rust HTTP clients. Python lives in `research/` for benchmark tooling and doc-intel experiments, run by developers, not shipped in the installer. If a Python module later proves necessary at runtime, it runs as a sidecar over stdio JSON-RPC with no network permission, under a new ADR.

## ADR-0005 — SQLite via `rusqlite` (bundled) with embedded SQL migrations
**Status:** Accepted
**Decision:** `rusqlite` with the `bundled` feature (no system SQLite), WAL mode, single writer task. Own ~100-line migration runner with checksums rather than an ORM.
**Consequences:** Synchronous API wrapped in `spawn_blocking`/a writer thread. No compile-time query checking; covered by repository tests.

## ADR-0006 — Type generation Rust → TypeScript with `ts-rs`
**Status:** Accepted
**Decision:** Domain/IPC structs derive `ts_rs::TS`; bindings are generated in a test and committed; CI fails on drift.

## ADR-0007 — License: Apache-2.0
**Status:** Accepted (2026-11-25, confirmed by the project owner). `LICENSE` holds the full text; `NOTICE` covers third-party components and excludes the logo and hero image.
**Reason:** Permissive, includes an explicit patent grant, common for security tooling.

## ADR-0008 — Graph visualization: custom canvas renderer
**Status:** Accepted (revised 2026-11-25, Phase 4)
**Context:** Cytoscape.js was planned, but it throws on import when the WebView runs with Tauri's `freezePrototype` (it assigns `toString` on objects whose inherited property is frozen).
**Decision:** Keep `freezePrototype` (prototype-pollution hardening) and draw the surface graph with a small canvas renderer: deterministic radial BFS layout, pan/zoom/click hit-testing, labels only when zoomed in and under 800 nodes. One fewer dependency.
**Consequences:** Fewer layout options than a graph library; layout of 5,000 nodes measured under 500 ms in tests. Revisit (e.g. WebGL) if large real surfaces need it.

## ADR-0009 — Frontend stack: Vite + React + TypeScript strict, plain CSS with design tokens
**Status:** Accepted (amended 2026-11-25, Phase 1)
**Decision:** React 19, Vite, TypeScript strict with `noUncheckedIndexedAccess`. State: React state, one settings context and a small `useAsync` hook — Zustand and TanStack Query were dropped because Phase 1 did not need them (Rule 11). Revisit when Phase 5 adds high-frequency event streams. Fonts are bundled locally (Outfit, JetBrains Mono via Fontsource) — no CDN requests.
**Reason:** Few dependencies; no CSS framework lock-in; tokens map directly to the brand palette.

## ADR-0011 — `hound-fetch`: a separate client for user-entered documentation
**Status:** Accepted (2026-11-25, Phase 2)
**Context:** Policy pages must be downloaded, but ADR-0002 reserves target traffic for `hound-egress`.
**Decision:** A small leaf crate fetches only URLs the user typed as policy sources (GET, no cookies/credentials, size/time caps, final URL recorded). It is classified as infrastructure egress, is never fed discovered URLs, and `hound-policy` may not depend on it (CI-checked). The desktop shell glues fetch → policy.

## ADR-0012 — AI policy proposals must be grounded
**Status:** Accepted (2026-11-25, Phase 2)
**Decision:** AI output is parsed into typed `RuleBody` values and kept only if (1) its quote is found in the document (whitespace/case-insensitive), (2) scope targets appear in that quote as whole tokens (wildcards literally), and (3) the body passes the same validation as user edits. Survivors are always `proposed`. `hound-policy` builds prompts and validates output but never calls a model; `hound-ai` never interprets policy.

## ADR-0013 — `hound-scope`: one matcher for compiler and gateway
**Status:** Accepted (2026-11-25, Phase 3)
**Context:** The gateway must use exactly the same canonicalization and matching as the policy compiler, but must not depend on the policy engine (ARCHITECTURE §2).
**Decision:** Target parsing, request-URL canonicalization, inclusion/exclusion matching and the Public Suffix List checks live in a small pure crate, `hound-scope`, used by both. The `psl` crate supplies the compiled-in Public Suffix List (replacing the Phase 2 hand list).

## ADR-0014 — Gateway and permit design
**Status:** Accepted (2026-11-25, Phase 3)
**Decision:** The gateway is a library object held once per process (kill switch, token buckets in memory) that evaluates against the database on every call, so policy and authorization changes take effect immediately without cache invalidation. `Permit` is sealed (private field). DNS goes through a `Resolver` trait so suite S can inject adversarial answers. Every decision is written to the hash-chained audit log, including simulations.

## ADR-0010 — Short repository path on Windows
**Status:** Accepted (2026-11-25)
**Context:** MSVC's linker fails with `LNK1104` when build paths exceed 260 characters.
**Decision:** Keep the repository at a short path (e.g. `Documents\HOUND`). Contributors with deep paths can set `CARGO_TARGET_DIR` to a short directory.

## ADR-0015 — Verification is enforced by the schema; rules run on stored evidence
**Status:** Accepted (2026-11-25, Phase 7)
**Decision:** Findings reach `verified` only through `transition_finding`. Triggers refuse it unless the latest (append-only) verification record is deterministic or manual. Rules are versioned pure functions over the scrubbed, stored exchange and never send requests. Reports are escaped per format and scrubbed again on export.

## ADR-0016 — AI hypotheses: grounded, coverage-adding, lab-only
**Status:** Accepted (2026-11-25, Phase 8)
**Decision:** A model sees only in-scope, fetched endpoints as canonical URLs and parameter names; no values, bodies or headers. Its answer is kept only if each hypothesis names a listed endpoint, an allowed benign category and existing non-identifier parameters, and adds coverage the heuristics lack. Accepted hypotheses become ordinary tasks (`ai_suggestion`) with the same eligibility, gateway and inert probes. They are refused for non-lab projects twice: by the command (no context is built, so nothing is sent) and by the orchestrator (the task is blocked). Enabling them outside labs requires Suite L evidence first; v0.1 is not enough (see `research/benchmarks/lab`).
