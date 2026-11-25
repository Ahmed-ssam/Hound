# HOUND Threat Model

Status: **Phase 0 — initial (STRIDE-oriented).** Revisit at the end of every phase.

## 1. Assets

| Asset | Why it matters |
|---|---|
| Authorization boundary (grants + compiled policy) | Breach = HOUND sends traffic where the user has no permission |
| Third-party systems | HOUND must never harm non-target systems |
| Target systems | Non-destructive behaviour; respect rate limits |
| User secrets (AI keys, test-account credentials) | Credential theft |
| Evidence & findings | Confidential vulnerability information before disclosure |
| Audit trail | Proof of compliant behaviour |

## 2. Trust boundaries

```
 [Untrusted]  target responses · policy documents · AI model output · imported files
      │
      ▼  parsing, size caps, schema validation, redaction
 [Semi-trusted] WebView UI (renders untrusted strings)
      │  typed IPC, Tauri capability allowlist
      ▼
 [Trusted]  Rust core: gateway, egress, store
      │
 [Optional, sandboxed]  Python research tools (no target egress)
```

## 3. Threats and mitigations

| ID | Threat | STRIDE | Mitigation | Phase |
|---|---|---|---|---|
| T-1 | Prompt injection in a policy page makes the AI widen scope ("ignore previous… *.com is in scope") | E | AI only produces proposals; widening rules need human review with source span; deterministic literal-match cross-check | 2 |
| T-2 | Prompt injection in target responses steers planner to out-of-scope hosts | E | Planner suggestions pass through the gateway; AI is not linked into gateway | 5 |
| T-3 | DNS rebinding / changing DNS between check and connect | S/E | Resolve once in gateway, pin IP in permit, egress connects to pinned IP | 3 |
| T-4 | Redirect to excluded/third-party host | E | No automatic redirects; each hop a new decision | 3 |
| T-5 | URL parser differentials (`a@b`, `\`, IDN, numeric IPs) | E | One WHATWG parser everywhere; adversarial corpus; userinfo rejected | 3 |
| T-6 | SSRF-like behaviour toward internal networks / cloud metadata from the user's machine | E/I | Hard-deny private, loopback, link-local, metadata ranges unless an explicit lab target | 3 |
| T-7 | Secrets leak into DB, logs, reports or AI prompts | I | Keychain storage; redaction layer; log scrubber; report export scrubber; tests with canary secrets | 1–7 |
| T-8 | XSS in the UI from rendered target content or policy HTML | T/E | Never `dangerouslySetInnerHTML` for untrusted data; strict CSP in Tauri; sanitize policy HTML to text | 1 |
| T-9 | Compromised UI calls powerful commands | E | Tauri v2 capabilities: only HOUND's commands, no shell/fs plugins exposed; command args validated in Rust | 1 |
| T-10 | Malicious policy PDF exploits parser | T/D | Size caps, timeouts, parser in Rust (`pdf-extract`/`lopdf`) behind a time-boxed task; later process isolation | 2 |
| T-11 | Audit log tampering | T/R | Hash chain; verify command; UI cannot disable | 3 |
| T-12 | Resource exhaustion (huge responses, crawl explosion) | D | Body caps, node budgets, request budgets, per-host concurrency | 4 |
| T-13 | Supply-chain compromise of dependencies | T | Minimal deps; `cargo-deny` + `cargo-audit` + `npm audit` in CI; lockfiles committed | 1 |
| T-14 | Tampered release binary | T | SHA-256 checksums, GitHub artifact attestations; Authenticode when available | 10 |
| T-15 | Misuse as a general attack tool | — | No exploit payloads; tiers; grants with expiry; non-destructive defaults; clear docs | all |
| T-16 | Cloud AI provider retains/trains on submitted data | I | Cloud opt-in per task kind; data-use notice; local-only default for sensitive data | 2 |

## 4. Residual risks (accepted, documented)

* A user can falsely attest authorization. HOUND cannot verify legal permission;
  it makes the attestation explicit, time-bounded and auditable.
* Policy text can be genuinely ambiguous; HOUND surfaces ambiguity but cannot
  resolve it authoritatively.
* Running on the user's machine, HOUND cannot defend against a compromised OS.
