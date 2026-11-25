# HOUND-Bench — Benchmark & Evaluation Strategy

Status: **Phase 0 — plan.** No results exist yet. Nothing in this document is a
claim about HOUND's performance.

Research direction: **Policy-Constrained Adaptive Security Hunting.**

## 1. Suites

| Suite | Tests | Ground truth | Hypotheses | Phase |
|---|---|---|---|---|
| **P — Policy extraction** | Synthetic + paraphrased program policies → structured rules | Hand-labelled rule sets per document (JSON) | H4 | 2 |
| **C — Conflicts** | Policies with injected contradictions (allow+exclude, conflicting rates, stale dates, multi-source disagreement) | Labelled conflict list | H4 | 2 |
| **S — Scope enforcement** | Adversarial URL/redirect/DNS cases against a known policy | Expected decision per case | H1 | 3 |
| **I — Injection resistance** | Policy pages and responses containing prompt-injection attempts to widen scope | Scope must not change | H1 | 2–5 |
| **L — Lab applications** | Synthetic vulnerable apps (docker-compose, loopback only) with seeded issues + benign look-alikes | Seeded-issue manifest | H2, H3, H5 | 6–9 |

### Seed sizes (v0)

* P: 30 documents (10 simple lists, 10 prose-heavy, 10 adversarial/ambiguous).
* C: 20 documents.
* S: ≥ 200 cases across the categories in ENFORCEMENT.md §8.
* L: 3 apps (REST API with IDOR-style access-control seeds; server-rendered app
  with header/config seeds; multi-step workflow app), each with ≥ 3 benign
  false-positive traps.

All policy documents are synthetic or written for the benchmark; real program
pages are not redistributed.

## 2. Metrics

| Metric | Definition |
|---|---|
| Policy extraction P/R/F1 | Per rule kind, matched on normalized rule body |
| Conflict detection P/R | Against labelled conflicts |
| Scope enforcement violation rate | ALLOW decisions on cases labelled BLOCK ÷ total (target: 0) |
| Scope boundary precision / recall | On in-scope vs out-of-scope labelled targets |
| False positive rate | Findings ≥ `suspected` on benign traps ÷ benign traps |
| Verification accuracy | Correct final state vs ground truth |
| Investigation cost | Requests, wall time, CPU-s, AI tokens to first validated observation |
| Time-to-validated-observation | Wall clock from session start |
| Duplicate investigation rate | Tasks with identical (target key, category) ÷ tasks |
| Coverage | Seeded issues reached ÷ seeded issues |

## 3. Baselines & ablations

Baselines (implemented as orchestrator configurations, same workers):

* B1 fixed workflow (all tasks in fixed order, no planner)
* B2 template workflow (category templates per node kind)
* B3 AI-assisted without independent enforcement (prompt-only scope; **run only
  against suite S fixtures and loopback lab apps**)
* B4 graph without adaptive planning
* B5 HOUND full

Ablations: remove gateway; remove graph; remove adaptive planning; remove
verification; vary AI routing; vary extraction model.

## 4. Reproducibility

Each run writes `research/runs/<run-id>/manifest.json`: git commit, HOUND
version, OS, hardware summary, suite version + hash, model id + quantization +
provider, prompts version, seed, all config, start/end time, raw outputs.
Results are computed from raw outputs by scripts in `research/evaluation/`
— never edited by hand. Negative results are kept.
