# HOUND — System Architecture

Status: **Phase 0 — accepted baseline** · Last revised: 2026-11-25

This document is the authoritative description of how HOUND is built. Detailed
contracts live in sibling documents:

| Document | Covers |
|---|---|
| [INTERFACES.md](INTERFACES.md) | Internal APIs: Rust traits, IPC commands, events |
| [DATA_MODEL.md](DATA_MODEL.md) | Domain types and SQLite schema |
| [ENFORCEMENT.md](ENFORCEMENT.md) | Authorization and the Policy Enforcement Gateway |
| [AI_PROVIDERS.md](AI_PROVIDERS.md) | Provider abstraction, Task Router, privacy |
| [../security/THREAT_MODEL.md](../security/THREAT_MODEL.md) | Threats, trust boundaries, mitigations |
| [../research/BENCHMARK_STRATEGY.md](../research/BENCHMARK_STRATEGY.md) | HOUND-Bench and evaluation |
| [../adr/](../adr/) | Architecture Decision Records |

---

## 1. Shape of the system

HOUND is a **single-user, local-first desktop application**. One process tree:

```
┌──────────────────────────── HOUND desktop process (Tauri) ─────────────────────────────┐
│                                                                                         │
│  WebView2 (React + TS)          Tauri IPC (typed commands + events, allowlisted)        │
│  ┌──────────────────┐   invoke  ┌───────────────────────────────────────────────────┐  │
│  │  UI: screens,    │──────────▶│  hound-app  (command handlers — thin, validated)  │  │
│  │  stores, graph   │◀──────────│                                                   │  │
│  └──────────────────┘   events  └──────────────┬────────────────────────────────────┘  │
│        no network,                             │                                        │
│        no fs access                            ▼                                        │
│                         ┌──────────────────────────────────────────┐                    │
│                         │           hound-orchestrator             │                    │
│                         │ sessions · task lifecycle · budgets ·    │                    │
│                         │ cancellation tree · scheduler            │                    │
│                         └───┬─────────┬──────────┬──────────┬──────┘                    │
│              ┌──────────────┘         │          │          └──────────────┐            │
│              ▼                        ▼          ▼                         ▼            │
│   ┌────────────────────┐  ┌──────────────┐ ┌────────────────┐  ┌──────────────────────┐ │
│   │ hound-policy       │  │ hound-surface│ │ hound-planner  │  │ hound-evidence       │ │
│   │ ingest · extract · │  │ graph store, │ │ scoring,       │  │ + hound-verify       │ │
│   │ conflicts · compile│  │ normalization│ │ explanations   │  │ provenance, states   │ │
│   └─────────┬──────────┘  └──────────────┘ └────────────────┘  └──────────────────────┘ │
│             │ CompiledPolicy (immutable, hashed)                                         │
│             ▼                                                                            │
│   ┌──────────────────────────────────────────────────────────────┐                      │
│   │ hound-gateway  — Policy Enforcement Gateway (no AI deps)      │◀── workers request  │
│   │ decide() → ALLOW | BLOCK | REQUIRE_REVIEW | SUSPEND           │    permits here     │
│   │ owns: resolver, IP pinning, rate buckets, audit log           │                      │
│   │ hound-egress: the ONLY target-facing HTTP client              │──▶ authorized       │
│   └──────────────────────────────────────────────────────────────┘     targets          │
│                                                                                          │
│   ┌──────────────────────────────────────┐        ┌─────────────────────────────┐       │
│   │ hound-ai  (provider trait, router,   │──────▶ │ AI providers (Ollama local, │       │
│   │ redaction, budget, cache)            │        │ Gemini, OpenAI-compatible)  │       │
│   └──────────────────────────────────────┘        └─────────────────────────────┘       │
│                                                                                          │
│   hound-store (SQLite, WAL, migrations)   ·   OS keychain (secrets)                      │
└──────────────────────────────────────────────────────────────────────────────────────────┘
          optional, out-of-process:  python research tools (benchmarks, doc-intel experiments)
```

Two egress paths exist and are kept physically separate:

1. **Target egress** — anything that touches a system under test. Only
   `hound-egress` can do this, and only with a `Permit` minted by `hound-gateway`.
2. **Infrastructure egress** — AI providers and (later) update checks. Destination
   hosts come from user configuration, never from discovered content. The AI
   router refuses any provider endpoint that matches an in-scope target.

## 2. Module boundaries

The Rust core is a Cargo workspace. Every crate below is a plain library with no
Tauri dependency, so the whole engine runs headless (tests, benchmark harness,
future CLI).

| Crate | Responsibility | May depend on | Must NOT depend on |
|---|---|---|---|
| `hound-types` | Shared IDs, enums, domain structs, errors | serde | anything else in workspace |
| `hound-store` | SQLite pool, migrations, repositories | types | gateway, ai |
| `hound-policy` | Ingestion, parsing, extraction pipeline, conflict detection, compiler | types, store, ai (proposals only) | gateway, egress |
| `hound-gateway` | Authorization + enforcement decisions, resolver, rate limiting, audit | types, store | **ai**, planner, policy-extraction |
| `hound-egress` | Target HTTP client; requires `Permit`; no redirect following; IP pinning | types, gateway | ai |
| `hound-surface` | Surface graph model, normalization, dedup, incremental updates | types, store | egress |
| `hound-planner` | Task generation, scoring, explanations, stopping criteria | types, store, surface, ai (suggestions) | egress |
| `hound-orchestrator` | Sessions, scheduling, budgets, cancellation, worker supervision | all of the above | — |
| `hound-workers` | Worker trait + passive/discovery workers | types, egress (via `Permit`) | gateway internals, ai |
| `hound-evidence` | Evidence records, blobs, provenance, findings lifecycle | types, store | ai (for verification) |
| `hound-verify` | Deterministic verification rules, state transitions | types, evidence | — (AI only as advisory input) |
| `hound-report` | Report rendering (MD/HTML/JSON; PDF via WebView print) | types, evidence | egress |
| `hound-ai` | Provider trait, router, redaction, budgets, cache | types, store | gateway, egress |
| `hound-sysinfo` | Hardware probe, resource monitor, model compatibility | types | — |
| `apps/desktop/src-tauri` | Tauri shell; IPC handlers only | orchestrator, … | — |

The dependency rules marked **must not** are enforced in CI by a
`scripts/check-deps` step (cargo metadata graph check). The most important one:
**`hound-gateway` cannot link `hound-ai`.** AI cannot influence a decision because
the code that decides cannot call it.

## 3. Core flows

### 3.1 Policy → enforceable scope

```
source (URL / file / paste)
  → acquire (user-initiated fetch through infra path, or file import) → PolicySnapshot (sha256)
  → parse (html/md/txt/pdf) → sections with byte offsets
  → extract
       deterministic extractors (domain lists, wildcard patterns, "out of scope" headings, rate phrases)
       + optional AI extractor → PolicyProposal (JSON Schema-validated, every rule cites a span)
  → normalize + conflict detection
  → user review: accept / edit / reject each scope-affecting rule
  → compile → CompiledPolicy { version = sha256(canonical rules) }  (immutable)
  → activate → gateway swaps Arc<CompiledPolicy>; dependent decisions invalidated
```

No rule reaches the compiler without (a) passing schema validation and (b) a
human acceptance for any rule that *widens* scope. Rules that *narrow* scope
(exclusions, prohibitions, rate limits) from deterministic extractors may be
auto-accepted because erring toward restriction is safe; AI-proposed narrowing
rules are still shown for review.

### 3.2 Task → network request

```
Planner proposes Task(target, category, risk)
  → Orchestrator asks Gateway.decide(OperationRequest)
       SUSPEND/BLOCK/REQUIRE_REVIEW → task parked with reason (visible in Hunt Control)
       ALLOW → Permit { decision_id, pinned_ip, policy_version, restrictions, expires_at }
  → Worker executes via Egress.send(permit, request)
       Egress re-checks: permit unexpired, policy_version == active, host matches, IP pinned
       redirects are returned, never followed; a follow-up needs a NEW decision
  → Response → Evidence (redacted, hashed) → Surface updates → Planner re-scores
```

### 3.3 Cancellation

A `CancellationToken` tree: app → session → task → request. Cancelling a node
cancels all descendants; workers must poll `token.cancelled()` at every await
point (enforced by the worker harness wrapping each future in `select!`).
Gateway `SUSPEND` on policy change triggers cancellation of all affected tasks.

## 4. Concurrency model

* Tokio multi-threaded runtime. Worker pool size = `min(user.max_workers, cpu_cores - 1)`.
* Per-host concurrency and rate come from the gateway's token buckets, keyed by
  `(program_id, registrable_domain)`; the effective limit is the **minimum** of
  policy limit, user limit and HOUND's safe default (2 rps / host).
* SQLite: one writer task with a bounded channel (batching inserts), a small
  reader pool. WAL mode.
* Events to UI are coalesced (≤ 20 Hz per channel) so a fast crawl cannot flood
  the WebView.

## 5. Architectural risks (Phase 0 analysis)

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| R1 | DNS rebinding / TOCTOU between check and connect | Out-of-scope traffic | Gateway resolves; Egress connects to the pinned IP with SNI/Host set to the hostname; no second resolution |
| R2 | Redirects inherit authorization | Out-of-scope traffic | Client never follows redirects; each `Location` is a new decision |
| R3 | LLM mis-extracts scope (hallucinated wildcard) | Over-broad scope | Proposals require span citations; widening rules need human acceptance; deterministic cross-check flags rules with no literal match in source |
| R4 | URL parsing confusion (`a.com@b.com`, IDN homographs, decimal IPs, trailing dots) | Scope bypass | Single canonical URL parser (`url` crate, WHATWG); adversarial test corpus in HOUND-Bench S-suite; IP-literal targets disallowed unless explicitly in scope |
| R5 | Users treat "Verified" as ground truth | Bad reports | Verification records method + limitations; Verified requires deterministic evidence, never AI alone |
| R6 | Dual-use misuse | Reputational / legal | Non-destructive defaults; risk tiers; active tiers locked behind explicit grant + lab profile; no exploitation payload library |
| R7 | Bundling Python bloats installer and widens attack surface | Install friction | AI providers implemented in Rust; Python is optional research tooling only (ADR-0004) |
| R8 | Free-tier AI terms (e.g. data used for training) | Privacy | Provider metadata includes data-use notice, shown before enabling; cloud is opt-in; redaction mandatory |
| R9 | Graph rendering performance at 10k+ nodes | UI stalls | Server-side (Rust) filtering/aggregation; WebGL renderer; level-of-detail clustering |
| R10 | Code-signing cost / SmartScreen warnings | Trust | Ship SHA-256 checksums + signed provenance (GitHub artifact attestations); add Authenticode when a certificate is available |
| R11 | WebView2 missing on older Windows | Startup failure | Tauri bundles the WebView2 bootstrapper in the installer |

## 6. Non-goals (explicit)

* No exploitation payload library, no persistence, no post-exploitation.
* No scanning of targets not represented in an active `AuthorizationGrant`.
* No multi-user server mode in v1.
* No "autonomous agent" that chooses its own targets.
