<p align="center">
  <img src="assets/brand/hound-hero.jpg" alt="Hound">
</p>

> **Status: pre-alpha — v0.1.0 release candidate. Windows installers are built and smoke-tested; the clean-machine test and the owner's remaining release steps (signing, publishing) are pending. See `docs/USER_GUIDE.md`, `CHANGELOG.md` and `SECURITY.md`.**
> See [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md).

HOUND is a desktop, open-source, AI-assisted platform for **authorized** web
security investigation. It turns a program's policy into enforceable,
reviewable rules, then plans and runs non-destructive investigations strictly
inside those rules, recording evidence for every observation.

Workflow: **Understand → Establish Boundaries → Discover → Model → Plan → Investigate → Evaluate Evidence → Report**

## Design commitments

* **Independent enforcement.** Every target-facing request needs a permit from
  a deterministic Policy Enforcement Gateway. AI cannot authorize anything —
  the gateway does not even link the AI module.
* **Fail closed.** Missing, expired, ambiguous or conflicting authorization stops work.
* **Evidence before claims.** A finding is never *Verified* on an AI model's say-so.
* **Local-first & private.** Data stays on your machine; local models via
  Ollama; cloud AI is opt-in, redacted, and budgeted.
* **Useful without AI.** Every AI task has a deterministic fallback.

## Architecture

Tauri 2 shell · Rust core (headless library workspace) · React + TypeScript UI ·
SQLite · provider-agnostic AI (Ollama, Gemini, OpenAI-compatible).
Details: [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md).

## Features

| Area | Phase | Status |
|---|---|---|
| Projects, settings, desktop shell | 1 | ✅ implemented |
| Policy ingestion, extraction, review, conflicts, versioning | 2 | ✅ implemented |
| AI providers (Ollama, Gemini, OpenAI-compatible), redaction, budgets | 2 | ✅ implemented (not yet tested against a real model) |
| Authorization grants, enforcement gateway, audit trail | 3 | ✅ implemented (207-case adversarial suite: 0 violations) |
| Surface discovery & graph explorer | 4 | ✅ implemented (loopback lab sites only so far) |
| Hunt planner with explanations | 5 | planned |
| Controlled workers | 6 | planned |
| Evidence, verification, reports | 7 | planned |

## Safety and authorization

HOUND is for systems you are explicitly authorized to test. It does not ship
exploitation payloads, does not perform destructive or state-changing actions
outside a declared lab, and records every enforcement decision in a
tamper-evident audit log. The existence of a bug bounty program is not, by
itself, authorization.

## Development setup (Windows)

Required: Rust (MSVC toolchain), Node.js LTS, Git, Visual Studio 2022 Build
Tools (C++ workload). WebView2 ships with Windows 11.

```powershell
winget install --id Rustlang.Rustup -e
winget install --id OpenJS.NodeJS.LTS -e
winget install --id Git.Git -e
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Keep the repository at a short path such as `Documents\HOUND`: the MSVC linker
fails on paths longer than 260 characters.

In Windows PowerShell, use `npm.cmd` (and `npx.cmd`): the default execution
policy blocks the `npm.ps1` script that plain `npm` resolves to.

```powershell
cd apps/desktop
npm.cmd install
npm.cmd run tauri dev    # run the desktop app with hot reload
```

```powershell
cargo test --workspace   # Rust tests (also regenerates TypeScript bindings)
```

```powershell
cd apps/desktop; npm.cmd test
```

```powershell
node scripts/check-deps.mjs   # crate dependency boundaries (ADR-0002/0003)
```

## Research

HOUND is also a research platform for *policy-constrained adaptive security
hunting*. The evaluation plan is in
[docs/research/BENCHMARK_STRATEGY.md](docs/research/BENCHMARK_STRATEGY.md).
No results have been produced yet.

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). The HOUND logo and hero image are not covered by the license.
