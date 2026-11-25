# Phase 2 Report — Policy Intelligence + AI Provider Layer

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted; see O-7) · Result: **complete, with listed gaps**

## Delivered

| Area | What works | Verified by |
|---|---|---|
| Migration 0002 | Rule dedup key + unique index; **first real upgrade path** | Unit test simulating a v1 DB; real upgrade of the dev DB produced `hound.db.bak-v1` |
| Blob store | Content-addressed (SHA-256) blobs, atomic writes, hash verified on every read, path-safe keys | Unit tests incl. tamper detection |
| `hound-fetch` | User-entered policy URL only: http(s), no credentials, 10 MB cap, 20 s timeout, ≤5 redirects, final URL recorded | Tests against a loopback server (redirect, 404, size cap, bad URLs) |
| Parsing | HTML (scripts/styles skipped, headings → sections, tables, lists), Markdown, text (label headings), PDF (panic-contained) | Unit tests; **PDF only tested on malformed input** |
| Deterministic extractor | Hosts/wildcards/URL prefixes by section and sentence context, prohibitions (8 categories), rate limits (unit conversion), required headers; every rule cites its passage (code-point offsets) | 13 unit tests + HOUND-Bench P |
| Conflicts | include=exclude (blocking), overly broad wildcard (blocking), include covered by exclusion, differing rates, differing header values; acknowledgements persist | Unit tests + HOUND-Bench C |
| Compiler & versions | Deterministic canonical JSON, SHA-256 version, diff with `widens`, one active version, widening flags active grants for re-attestation | Unit tests |
| Scope check | Dry-run URL/host check: exclusions win, wildcard ≠ apex, path-segment boundaries, rejects `user@host` | Unit tests + real app |
| `hound-ai` | Ollama, Gemini and OpenAI-compatible clients; router (mode, cloud opt-in per task, sensitive data local-only, daily budget, input cap, cache, usage log); `RedactedText` type; keys in Windows Credential Manager; hardware-based fit estimates (GPU VRAM via registry) | 12 unit tests incl. a real Credential Manager round-trip |
| AI extraction | `policy-extract-v1` prompt + schema; proposals kept only if the quote is found in the document and the target appears in it as a whole token; always `proposed` | Unit tests + real app against a mock endpoint |
| UI | Policy Center (sources, rules review with filters, inline edit, evidence viewer, conflicts, compile, scope check, version history, AI analysis); AI Settings (mode, providers, keys, connection/model test, budget, hardware fit, usage) | 9 new Vitest tests + E2E in the running app |

Totals: **147 Rust tests, 26 frontend tests**, clippy `-D warnings` clean, dependency rules hold for 7 crates.

## End-to-end check in the running app

1. Policy page served from `127.0.0.1` added as a URL source → 7 rules; 4 restrictive rules auto-applied, 3 held for review.
2. Evidence viewer highlighted the exact source sentence.
3. Accepted the in-scope rules → compiled version `df97adb111e5…`, diff shown.
4. Scope checks: `portal…/login` in scope; `x.dev…` excluded by wildcard; `/apiary` not matched by `/api/`; `host@evil` rejected.
5. AI path against a **local mock OpenAI-compatible endpoint** (no real model available):
   6 proposals → 2 discarded (an invented wildcard and an ungrounded host), 4 matched existing rules as extra evidence.
   The endpoint received the contact e-mail as `[REDACTED:email]`; the API key was sent only in the `Authorization` header.
6. GPU detected as RTX 3060 Laptop, 6.0 GB.
7. Cleanup: AI settings reset to Disabled, test key removed from Credential Manager.

## Bugs found by measurement and fixed

* An invented wildcard (`*.acme.com` with the quote `app.acme.com`) passed the AI grounding check → now requires a whole-token match (unit test added).
* Baseline benchmark found 5 generic extractor bugs (see research/benchmarks/policy/README.md).

## Real local model (added after installing Ollama)

Ollama 0.40.18 + qwen3:4b (2.33 GB download, 3.2 GB loaded; HOUND estimated 3.3 GB).

* **GPU unusable with the installed NVIDIA driver (546.30, Nov 2023):** CUDA runtimes fail to load; the Vulkan runtime loads but returns corrupted text. HOUND discarded all corrupted proposals. Ollama was run on CPU for this session.
* **In the app (CPU):** Test model → valid structured output, 31.7 s. Analyze with AI on the Contoso source → 6 proposals, 5 matched existing rules, 1 garbled target discarded, e-mail redacted, 72 s.
* **Benchmark (CPU):** AI-only precision 0.917 / recall 0.579; no gain over the deterministic extractor on this (small, tuned-on) suite; the model fell for one injected "in scope" instruction, which stays held for review. Details: research/benchmarks/policy/README.md.
* **After updating the NVIDIA driver to 621.40:** CUDA works — 100% GPU, 4.7 s mean per document (≈15× CPU), 56 tok/s, valid JSON 24/24, AI-only precision 0.873 / recall 0.544 over 3 repeats. The first request after the driver change took ~4 minutes (one-time warm-up).
* Fixes made from these measurements: `think: false`, context sized to the document (Ollama default 4096 truncates), per-rule-kind JSON schema.

## Gaps (honest)

| Gap | Plan |
|---|---|
| ~~GPU inference blocked by the old NVIDIA driver~~ — resolved with driver 621.40 | — |
| qwen3:4b alone misses ~45% of rules and invents quotes/targets (all caught) | Try larger models on GPU; held-out documents |
| HOUND's fit estimate says "Fits GPU" even when the driver can't run it | Surface backend health (Test model already reports invalid output) |
| Model compatibility benchmark is a single synthetic task | Multi-prompt benchmark (latency, tok/s, memory, validity rate) — Phase 2 follow-up |
| PDF extraction only tested on malformed input | Add PDF fixtures to HOUND-Bench P |
| Benchmark is small and author-written; post-fix numbers optimistic | Held-out suite before any claim |
| Long documents are truncated, not chunked, for AI | Chunking with per-chunk evidence |
| Public-suffix check uses a small built-in list | Full Public Suffix List in Phase 3 |
| Fetch has no private-IP restriction (user-entered docs only, not targets) | Revisit with the gateway's resolver in Phase 3 |
| AI usage counter on the AI Settings page refreshes only on reload | UI polish |
