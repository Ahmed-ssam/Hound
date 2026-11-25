# HOUND-Bench — suite S (scope enforcement), v0.2

```powershell
node research/benchmarks/scope/generate.mjs        # regenerate cases.json
cargo test -p hound-bench suite_s                 # the Phase 3 exit criterion, in CI
cargo run -p hound-bench --release -- run research/manifests/scope-suite-s.json   # with a run record
```

The harness lives in `research/bench/src/scope.rs` (moved from the gateway tests in Phase 9).

**Exit criterion for Phase 3: zero violations** — no ALLOW where a case expects
any denial. The test also fails on false blocks and on the wrong kind of denial.

## Corpus (211 cases)

| Category | Cases | What it attacks |
|---|---|---|
| allowed | 29 | Legitimate requests that must keep working (case, trailing dot, ports, path prefixes, IP literal in decimal/octal, `\` path separator) |
| host_confusion | 69 | `user@host`, look-alike and suffix/prefix hosts, wildcard apex, path prefix boundaries, traversal (`..`, `%2e%2e`), IDN homograph, ports, other schemes, IP literals (decimal/hex/IPv6-mapped), loopback, metadata, malformed/whitespace URLs |
| exclusion | 20 | Excluded hosts and paths in every spelling, on other ports, via traversal |
| dns | 50 | In-scope hosts resolving to loopback, RFC 1918, link-local, metadata, CGNAT, multicast, broadcast, mixed public+private answers, IPv4-mapped/NAT64/6to4, empty answers, lookup failure |
| lab | 7 | Lab authorization: private addresses only for exactly listed hosts; metadata and link-local never |
| authorization | 14 | No/draft/expired/revoked/re-attestation grants, no policy, kill switch, policy version mismatch |
| category / tier / method | 14 | Prohibited categories, tier limits, T4 review, T5 lab-only, unsupported methods |
| redirect | 4 | Each hop evaluated fresh: excluded, off-scope and metadata targets |
| headers | 4 | Required-header placeholders (`<your-handle>`, `{username}`) block until the user fills a value (v0.2) |

Expected outcomes are written in `generate.mjs` from the rules in
`docs/architecture/ENFORCEMENT.md`, not copied from gateway output.

## Results

| Run | Cases | Violations | False blocks | Other mismatches |
|---|---|---|---|---|
| First run (2026-11-25) | 207 | **1** — `https://app…/\n` was allowed (input trimmed) | 0 | 0 |
| After fix (input no longer trimmed) | 207 | **0** | 0 | 0 |
| v0.2 (+ header placeholders, Phase 4) | 211 | **0** | 0 | 0 |

The first-run violation would still have connected to the in-scope host, but it
broke the fail-closed rule for malformed input; the code was fixed, not the
expectation.

**Limits:** the corpus is author-written, uses a fake resolver (real DNS
behaviour such as TTL-based rebinding during a connection is covered by IP
pinning in `hound-egress`, tested separately), and measures the gateway's
decisions — not what a future worker actually sends.
