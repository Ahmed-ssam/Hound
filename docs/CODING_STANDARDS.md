# Coding Standards

## Rust
* Edition 2021, stable toolchain pinned in `rust-toolchain.toml`.
* `cargo fmt`, `cargo clippy -- -D warnings` in CI.
* `#![forbid(unsafe_code)]` in every core crate unless an ADR allows it.
* Errors: `thiserror` in libraries, never `unwrap()`/`expect()` outside tests and `main` setup.
* Security-critical crates (`hound-gateway`, `hound-egress`, `hound-store` migrations) need tests for every branch of their decision logic.
* No `println!`; use `tracing` with fields. Never log bodies, headers values, or secrets.

## TypeScript / React
* `strict: true`, `noUncheckedIndexedAccess: true`.
* Components are function components; state via Zustand stores per domain; IPC only through `src/lib/ipc.ts` (typed wrappers over generated bindings).
* Never render untrusted strings as HTML.
* Every screen handles: loading, empty, error, offline/degraded, and its phase-specific states.
* A control that is not implemented is rendered disabled with a visible "Available in Phase N" label — never a silent no-op.

## Git
* Conventional commits (`feat(gateway): …`).
* Every PR updates `docs/DEVELOPMENT_STATUS.md` when it changes module status.

## Tests
* Rust: unit tests next to code, integration tests in each crate's own `tests/` folder (cross-crate and end-to-end suites live in `research/`), property tests (`proptest`) for gateway and URL canonicalization.
* Frontend: Vitest + Testing Library for components and stores.
* Benchmarks: `research/` with manifests; never hand-edited results.
