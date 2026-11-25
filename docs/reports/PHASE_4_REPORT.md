# Phase 4 Report — Surface Discovery

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted) · Result: **complete**

## Delivered

| Area | What works | Verified by |
|---|---|---|
| Required-header placeholders | Policy headers like `X-Bug-Bounty: <your-handle>` block all traffic until you enter your value in the Authorization panel; HOUND never sends a placeholder | Suite S v0.2 (4 new cases) |
| Surface graph store | Deduplicated nodes (`project, kind, canonical key`) and edges; merged attributes; provenance; filters (kind, scope status, search); node detail with neighbours | 3 store tests |
| Discovery sessions | Stored with request, live stats, end state and stop reason; sessions left running by a crash are marked failed at startup | store test |
| `hound-discovery` (new) | Breadth-first crawl from exact in-scope targets (+ optional seeds): robots.txt honoured (incl. sitemaps), out-of-scope links recorded but never requested, redirects as fresh gateway decisions, forms and inputs mapped but never submitted, query values deduplicated, page/depth budgets, cancellation, kill switch, authorization or policy changes stop the run | 7 unit + 3 lab integration tests |
| Desktop | Background discovery with progress events, cancel, run history; Surface Explorer with a canvas graph (radial layout), list view, filters and node detail | 6 new Vitest tests + E2E |
| Robustness | Screens load lazily behind the error boundary — one failing screen no longer blanks the app | found during E2E |

Totals: **202 Rust tests, 38 frontend tests**, clippy clean, dependency rules hold for 11 crates.

## What the lab site actually received

Both the integration test and the real-app check use a loopback site that logs every request.
In the app (100-page / depth-4 budget, 14 s): 26 GET requests — robots.txt, sitemap, 24 pages.
**Never received:** `/admin/*` (excluded; also not via the 301 redirect or the sitemap entry),
`/private/*` (robots.txt), the login and search forms, the third-party CDN and GitHub links.
`/shop/item?id=0…11` was fetched once (endpoint deduplication).

## Decisions

* **ADR-0008 resolved: custom canvas renderer instead of Cytoscape.js.** Cytoscape crashes on
  import under Tauri's `freezePrototype` hardening. Weakening that security setting to fit a
  library was rejected. The radial layout is O(nodes + edges); laying out 5,000 nodes takes
  well under 500 ms in the test environment (asserted by a unit test). In-app drawing speed at
  that size has not been measured yet.
* **No subdomain enumeration.** Wildcard targets are shown as assets but not expanded — finding
  unlisted subdomains is active reconnaissance that policies often restrict.
* **robots.txt is honoured** even for in-scope paths.
* The worker reaches HTTP only through `hound-egress`; `check-deps.mjs` now checks *direct*
  HTTP-client dependencies so this intended path is allowed while a direct link would fail.

## Gaps (honest)

| Gap | Plan |
|---|---|
| Crawl is sequential (one request at a time) | Bounded concurrency in Phase 5 with the scheduler |
| JavaScript-rendered links are not discovered (HTML parsing only) | Consider a headless-browser worker later, under the same gateway |
| Response bodies are not stored (only status, type, size, hash, title) | Evidence store in Phase 7 |
| No real-world target tested — only loopback lab sites | Needs a program you are authorized to test |
| Graph drawing at 5k+ nodes not measured in the app | Measure with a large lab site |
