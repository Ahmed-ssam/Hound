# Phase 0 Report — Architecture and Foundation

Date: 2026-11-25 · Result: **complete (documentation)**, Phase 1 blocked on toolchain.

## Environment inspection

| Item | Found |
|---|---|
| OS | Windows 11 Home 10.0.22631 |
| CPU / RAM | Intel i7-11800H / 15.9 GB |
| GPU | NVIDIA RTX 3060 Laptop (6 GB VRAM) |
| WebView2 | present |
| Rust / Node / Git / MSVC Build Tools / Python | **not installed** (python.exe is the Store stub) |
| Disk | ~244 GB free |

## Key decisions (see `docs/adr/`)

1. Engine is a headless Rust library workspace; Tauri is only an adapter (ADR-0001).
2. One target-egress client, unusable without a gateway-minted `Permit` (ADR-0002).
3. Gateway cannot link the AI crate (ADR-0003).
4. AI providers in Rust; Python is research-only and not shipped (ADR-0004) — removes the need to bundle Python.
5. Database invariants carry the safety rules too: one active policy per project; AI-only cannot produce `verified`.

## Highest risks identified

DNS rebinding, redirect inheritance, URL parser confusion, LLM-hallucinated or
prompt-injected scope, users over-trusting "verified". Each has a concrete
mitigation and a benchmark suite (S, I) that tests it. See
ARCHITECTURE.md §5 and THREAT_MODEL.md.

## Deviations from the specification

| Spec | Change | Reason |
|---|---|---|
| Python for AI integration | AI providers in Rust | Avoids bundling Python; spec forbids requiring a Python install |
| Repo folders `core/policy-engine`, `scope-compiler` separate | Compiler lives inside `hound-policy` crate, folder kept as doc pointer | Compiler is a pure function over policy types; separate crate adds no isolation |
| `enforcement-gateway` | Split into `hound-gateway` + `hound-egress` crates | Lets CI forbid HTTP clients everywhere except egress |

## Not done in Phase 0

* No code compiled or tested (no toolchain).
* SQL schema written but not executed.
* No LICENSE file (owner decision).
