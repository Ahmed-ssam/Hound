# evaluation

Metrics are computed from raw outputs only, by `hound_bench::evaluate`
(`research/bench/src/lib.rs`, with suite-specific scoring in `research/bench/src/policy.rs`,
`research/bench/src/scope.rs` and `research/suite-l/src/lib.rs`).
`cargo run -p hound-bench -- evaluate <run-folder>` recomputes a run's results and
lists any difference from the stored `results.json`.
