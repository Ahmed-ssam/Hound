# HOUND research

Benchmarks, run manifests, raw outputs and results. The method is described in
`docs/research/BENCHMARK_STRATEGY.md`; the latest numbers are in
[`RESULTS.md`](RESULTS.md).

## Layout

| Path | What |
|---|---|
| `benchmarks/policy` | Suites P (policy extraction) and C (conflicts): documents, gold labels |
| `benchmarks/scope` | Suite S (scope enforcement): 211 generated cases |
| `benchmarks/lab` | Suite L (lab evaluation): description and caveats; the lab app is `suite-l/` |
| `manifests/` | Run manifests: suite, arms (configurations), repeats |
| `bench/` | `hound-bench`, the runner: run, evaluate, replay |
| `runs/` | One folder per run (never edited by hand) |

## Running

```powershell
cargo run -p hound-bench --release -- run research/manifests/lab-baselines.json
cargo run -p hound-bench --release -- evaluate research/runs/<run-folder>
cargo run -p hound-bench --release -- replay research/runs/<run-folder>
```

Each run folder contains:

* `manifest.json` — the manifest exactly as run.
* `environment.json` — git commit and whether the tree was dirty, HOUND
  version, versions of the planner, prompts, verification rules and policy
  extractor, content hashes of every suite, OS, CPU/RAM/GPU, and model
  details (parameter size, quantization).
* `raw.json` — everything the runs produced (findings, observations, tasks,
  requests the lab app received, gateway outcomes, extracted rules, raw model
  answers).
* `results.json` — metrics computed from `raw.json` only (mean, min, max and
  standard deviation per arm, plus every run).

`evaluate` recomputes `results.json` from `raw.json` and lists any difference,
so hand-edited results are detected. `replay` re-runs the stored manifest:
arms without AI must reproduce their raw outputs exactly; AI arms are compared
on metrics (models are not deterministic). Negative results are kept.

## Baselines and ablations available

| Arm (Suite L config) | Meaning |
|---|---|
| default | B5: HOUND with the full planner |
| `"order": "fixed"` | B1: fixed workflow, planner priorities ignored |
| `"max_tasks": N`, `"max_pages": N` | budget sweeps |
| `"score_on": "observations"` | verification removed (raw worker signals are scored) |
| `"ai_model": "…"` | AI hypotheses (local Ollama), `"coverage_filter": false` to ablate the filter |

Not available, by design: B3 (AI without independent enforcement) and
"remove the gateway". Both would send unenforced traffic; the strategy
document only allows them against fixtures, and Suite S already measures the
gateway in isolation.

## Folders from before manifests

Runs named `*-policy-deterministic`, `*-policy-ai-*` and the two older
`*-scope-suite-s` folders, plus `benchmarks/lab/results/`, were written by the
Phase 2–8 harnesses. They are kept as history; `hound-bench evaluate` does not
apply to them.
