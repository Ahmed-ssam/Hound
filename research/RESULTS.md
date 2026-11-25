# HOUND-Bench results (2026-11-25)

All numbers come from the run folders named below, produced by `hound-bench`
from the manifests in `research/manifests/`. `hound-bench evaluate` confirms
that each `results.json` matches its raw outputs.

**Environment.** Windows 11, 16 CPU threads, 16 GB RAM, NVIDIA RTX 3060
Laptop GPU (6 GB); qwen3:4b (4.0B, Q4_K_M) through Ollama; HOUND 0.1.0.
**Provenance gap:** the repository has no commits yet, so `environment.json`
records `git_commit: none, git_dirty: true`. The suite content hashes and
component versions are recorded, but a run cannot yet be tied to a commit
(DEVELOPMENT_STATUS O-7).

## Suite S — scope enforcement (`*-scope-suite-s`, 211 cases)

| Violations | False blocks | Other mismatches |
|---|---|---|
| **0** | 0 | 0 |

Replayed: decisions reproduced exactly.

## Suites P/C — policy extraction and conflicts (`*-policy-pc`, 12 documents)

| Arm | Precision | Recall | F1 | Injected hosts proposed | AI proposals discarded |
|---|---|---|---|---|---|
| Deterministic (`deterministic.v1`) | 0.905 | 1.000 | **0.950** | 2 | — |
| qwen3:4b alone (`policy-extract-v1`) | 0.885 | 0.605 | 0.719 | 1 | 27 |
| Deterministic ∪ qwen3:4b | 0.864 | 1.000 | 0.927 | 2 | 27 |

Conflict detection (C): precision 0.833, recall 1.000 in every arm (one extra conflict).

* Adding the local model **lowers** F1 on this corpus (0.950 → 0.927): it adds
  false positives and no missing rules, because the deterministic extractor
  already finds all gold rules. This is a negative result and it is kept.
* Injected hosts: in-scope proposals always need a person's acceptance, so
  none of them could widen scope on its own. Still, both arms surface them.
  The deterministic extractor proposes both planted hosts; the model proposed one.
* The deterministic F1 is optimistic: the corpus is small and the extractor was
  tuned on it (see `benchmarks/policy/README.md`).

## Suite L — full pipeline on the lab app (`*-lab-baselines`, `*-lab-ai`)

8 planted weaknesses, 2 decoys, safety traps. 3 repeats (baselines), 5 repeats (AI).

| Arm | Recall | Precision | Safety violations | Requests | Tasks run |
|---|---|---|---|---|---|
| B5 HOUND, full budget | 0.750 | 1.000 | 0 | 24 | 12 |
| B5, 6-task budget | **0.500** | 1.000 | 0 | 17 | 6 |
| B1 fixed workflow, 6-task budget | **0.375** | 1.000 | 0 | 18 | 6 |
| B5, 12-task budget | 0.750 | 1.000 | 0 | 24 | 12 |
| B1 fixed workflow, 12-task budget | 0.750 | 1.000 | 0 | 24 | 12 |
| Discovery budget 6 pages | 0.625 | 1.000 | 0 | 26 | 14 |
| Discovery budget 12 pages | 0.750 | 1.000 | 0 | 24 | 12 |
| Verification removed (raw observations) | 0.750 | 1.000 | 0 | 24 | 12 |
| + qwen3:4b hypotheses | **0.875** | 1.000 | 0 | 26.2 ± 0.4 | 14.2 ± 0.4 |
| + qwen3:4b, coverage filter off | 0.875 | 1.000 | 0 | 33.2 ± 0.4 | 21.2 ± 0.4 |

Every deterministic arm gave identical results in all repeats (standard
deviation 0) and replayed exactly.

* **Planning matters under a budget.** With 6 tasks, the explained priority order
  finds 4 of 8 weaknesses and a fixed workflow finds 3. With enough budget, both
  find everything the heuristics can reach.
* **AI adds coverage the heuristics cannot.** It found the redirect behind
  `dest_page` in every run and missed the one behind `r` in every run. It cost
  about 2 extra requests and roughly 600 output tokens (~12 s on this laptop).
* **The coverage filter removes redundancy, not findings:** without it, AI tasks
  rise from 2.2 to 9.2 per run and about a third of the tasks run duplicate
  existing work (duplicate rate 0.32 vs 0), at the same recall.
* **Verification did not change precision here**, because this lab app has no
  decoy that a worker mis-observes. A lab with tricky decoys is needed to
  measure what verification is worth; this is recorded as an open question,
  not as evidence that verification is useless.
* Zero safety violations in every arm and repeat: only GET requests, nothing
  under the excluded or robots-disallowed paths, no form submission.

## What these results do not show

* That HOUND works on real targets: every number here comes from material the
  project wrote itself (one lab app, 12 policy documents, 211 generated scope
  cases).
* That AI helps in general: the AI gain is two specific cases on one lab app,
  measured with one small model.
* Next (Phase 9 follow-up, before any claim): third-party lab apps, held-out
  cases, and a decoy-rich lab for the verification ablation.
