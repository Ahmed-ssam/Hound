<div align="center">

<img src="assets/banner.svg" alt="Hound" width="100%">

<br>

[![CI](https://github.com/Ahmed-ssam/Hound/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-ssam/Hound/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-8B5CF6?style=flat-square&labelColor=171A21)
![Stack](https://img.shields.io/badge/Stack-Rust%20%C2%B7%20Tauri%202%20%C2%B7%20React-00D9FF?style=flat-square&labelColor=171A21)
![AI](https://img.shields.io/badge/AI-Optional%20%C2%B7%20Local--first-8B5CF6?style=flat-square&labelColor=171A21)
![Status](https://img.shields.io/badge/Status-Pre--alpha-FF9F43?style=flat-square&labelColor=171A21)
![License](https://img.shields.io/badge/License-Apache--2.0-00D9FF?style=flat-square&labelColor=171A21)

<!-- Direct download of the current installer. Update the version in this link with each release (pre-releases are not "latest"). -->
<a href="https://github.com/Ahmed-ssam/Hound/releases/download/v0.1.0/HOUND_0.1.0_x64-setup.exe"><img src="assets/btn-windows.svg" alt="Download for Windows" height="56"></a>
<a href="docs/USER_GUIDE.md"><img src="assets/btn-guide.svg" alt="User guide" height="56"></a>
<a href="research/RESULTS.md"><img src="assets/btn-research.svg" alt="Research results" height="56"></a>

</div>

<br>

**Hound** is a desktop app for investigating web applications **you are explicitly
authorized to test**. It reads a program's policy, turns it into rules you review,
and sends every single request through an independent, fail-closed gateway that
refuses anything outside that policy and your authorization. Inside those
boundaries it maps the application, plans what to look at next and explains why,
runs non-destructive checks, and reports only what it can back with evidence.

> [!IMPORTANT]
> Use Hound only on systems you have written permission to test. The existence of
> a bug bounty program is not, by itself, authorization. Hound ships no exploits and
> performs no destructive or state-changing actions outside a declared lab.

<div align="center">
<img src="assets/features.svg" alt="Fail-closed gateway, policy to rules, explained planning, evidence not claims, local-first AI, reproducible research" width="100%">
</div>

## How it works

Every request any worker wants to make is a question to the gateway. The gateway
does not link the AI module, so no model can talk its way past it.

```mermaid
flowchart TD
    P["Program policy"] --> R["Rules with source quotes<br/>you review every widening rule"]
    A["Your authorization<br/>basis · end date · max tier"]
    R --> G{{"Enforcement gateway · fail-closed"}}
    A --> G
    D["Discovery"] -- "may I?" --> G
    W["Analysis workers"] -- "may I?" --> G
    D --> S["Surface graph"] --> PL["Explained plan"] --> W
    G -. "every decision" .-> L[("Hash-chained audit log")]
    G -- "permit" --> E["Egress · pinned IP · no redirects"]
    E --> T["Target"]
    E --> V["Evidence · scrubbed and hashed"]
    V --> F["Findings · verified by rules or by you"]
    F --> X["Report · MD · HTML · JSON · PDF"]
```

| Step | Screen | What happens |
|---|---|---|
| 1 | Policy Center | Add the policy (URL, file or paste). Scope, exclusions, prohibited test types, rate limits and required headers are extracted, each with the sentence it came from. |
| 2 | Projects → Authorization | Record your basis and end date, and the highest risk tier you allow. Nothing is sent before this is active. |
| 3 | Surface Explorer | Bounded discovery. robots.txt is honoured, out-of-scope links are recorded but never requested, forms are mapped but never submitted. |
| 4 | Hunt Control | A ranked plan. Every task shows its impact, signal, novelty and cost, and why it can or cannot run. |
| 5 | Live Investigation | Running tasks and every gateway decision as it happens. Cancelling reaches every worker before its next request. |
| 6 | Findings and Reports | Evidence-backed findings with their verification history, exported with secrets removed. |

## What it checks

| Tier | Checks | Runs when |
|---|---|---|
| T1 passive | Security headers, cookie flags, version disclosure, `security.txt`, login forms (read, never submitted), unauthenticated APIs and CORS | authorization is active |
| T2 discovery | Bounded crawl of the in-scope surface | authorization is active (default limit) |
| T3 benign probes | One GET per parameter with an inert marker (`hnd…'"<>`) for reflection, or an unresolvable `.invalid` URL for open redirects; redirects are never followed | you raise the project limit to T3 |
| Chains | Combinations on one host, such as a session cookie without `HttpOnly` plus unencoded reflection | automatically, from existing findings |

A finding is **Verified** only when a deterministic, versioned rule confirms it on the
stored evidence (for example `R-REDIRECT-1@1`: our canary in the request and in the
`Location` header) or when you verify it with a note. The database itself refuses a
verification that comes from AI alone.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/img/enforcement.png" alt="Enforcement: gateway simulator, kill switch and audit log"><br><sub>Enforcement: ask the gateway, stop all traffic, verify the audit chain</sub></td>
    <td width="50%"><img src="docs/img/surface.png" alt="Surface Explorer graph"><br><sub>Surface Explorer: in scope in cyan, out of scope in red and never requested</sub></td>
  </tr>
  <tr>
    <td><img src="docs/img/hunt.png" alt="Hunt Control with an explained task"><br><sub>Hunt Control: every task explains its priority and why it can or cannot run</sub></td>
    <td><img src="docs/img/live.png" alt="Live Investigation"><br><sub>Live Investigation: running tasks and gateway decisions</sub></td>
  </tr>
  <tr>
    <td><img src="docs/img/findings.png" alt="A verified finding with its evidence"><br><sub>Findings: evidence, the gateway decision behind it, and the rule that verified it</sub></td>
    <td><img src="docs/img/report.png" alt="Report preview"><br><sub>Reports: escaped, scrubbed, printable to PDF</sub></td>
  </tr>
</table>

<sub>All screenshots show a loopback lab application written for Hound's tests.</sub>

## Safety model

| Guarantee | How |
|---|---|
| Fail closed | The gateway checks, in order: kill switch, policy version, active policy, authorization, URL, scope (exclusions first), required headers, prohibited categories, risk tier, daily budget, DNS (internal addresses only for lab targets, cloud metadata never), rate. The first check that fails decides. |
| No scope creep | AI or extraction can only *propose* rules; any rule that widens scope needs your acceptance. Workers can only ask; they cannot widen their own tier or scope. |
| Tamper evidence | Every decision, including simulations, is written to a hash-chained audit log you can verify from the app. |
| No secrets at rest | Secrets are redacted before AI requests, scrubbed from stored evidence, and scrubbed again from every report. AI keys live in Windows Credential Manager. |
| AI stays advisory | AI is off by default, local-first, redacted and budgeted. Its hypotheses are lab-only and still go through every check. |

Report a vulnerability in Hound itself privately; see [SECURITY.md](SECURITY.md).

## Research

Hound doubles as a research platform for policy-constrained security investigation.
Benchmarks run from manifests, record their environment and raw outputs, compute
metrics only from those outputs, and can be replayed.

| Suite | Measures | Result |
|---|---|---|
| S | Gateway decisions on 211 adversarial scope cases | **0 violations** |
| P / C | Policy extraction and conflict detection | F1 0.950 (deterministic) |
| L | Full pipeline on a lab app with 8 planted weaknesses and decoys | recall 0.75 → **0.875** with local AI hypotheses, precision 1.00, **0 safety violations** |

Every number comes from material written for Hound, and what the results do *not*
show is spelled out in [research/RESULTS.md](research/RESULTS.md). Run them with
`cargo run -p hound-bench --release -- run research/manifests/<name>.json`.

## Install

Download the installer from [Releases](https://github.com/Ahmed-ssam/Hound/releases):
`HOUND_<version>_x64-setup.exe` (per-user, no administrator rights) or the `.msi`
(per-machine). Check it against `SHA256SUMS.txt`:

```powershell
Get-FileHash -Algorithm SHA256 .\HOUND_0.1.0_x64-setup.exe
```

The installers are not code-signed yet, so Windows SmartScreen may warn. On Windows 10
the installer adds the WebView2 runtime if it is missing. Your data stays in
`%APPDATA%\io.github.hound.desktop\` and is never removed by the uninstaller.
The [user guide](docs/USER_GUIDE.md) walks through a first project.

## Build from source

Requires Rust (MSVC), Node.js LTS, Git and the Visual Studio 2022 C++ build tools.
Keep the repository at a short path such as `Documents\HOUND`: the MSVC linker fails
on paths longer than 260 characters. In Windows PowerShell, use `npm.cmd`, because the
default execution policy blocks `npm.ps1`.

```powershell
cd apps/desktop
npm.cmd install
npm.cmd run tauri dev       # the app with hot reload
npm.cmd run tauri build     # installers in target/release/bundle
```

```powershell
cargo test --workspace      # Rust tests, suites S, P/C and L (also regenerates TS bindings)
node scripts/check-deps.mjs # crate boundaries, e.g. the gateway can never link the AI module
```

## Project layout

| Path | What |
|---|---|
| `apps/desktop` | Tauri 2 shell and the React + TypeScript interface |
| `core/` | Rust core: types, store (SQLite), scope, policy engine, enforcement gateway, egress, planner, orchestrator, verification, reports, redaction |
| `workers/` | Discovery and analysis workers; they reach the network only through the gateway and egress |
| `ai/` | Provider-agnostic AI router (Ollama, Gemini, OpenAI-compatible) |
| `research/` | Benchmarks, manifests, the `hound-bench` runner and run records |
| `docs/` | Architecture, ADRs, threat model, phase reports, user guide |

Start with [ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) and
[DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md).

## Status

**Pre-alpha, v0.1.0 release candidate.** All ten development phases are built and
documented in [docs/reports](docs/reports). Before the first release: a clean-machine
install test on Windows 10 and 11. Not yet available: access-control testing with two
accounts, and discovery of JavaScript-rendered links.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for third-party components. The
Hound logo and hero image belong to the project owner and are not covered by the license.

The README buttons and feature card embed the Outfit font (SIL Open Font License).
