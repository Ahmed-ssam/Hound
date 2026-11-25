# Authorization & Policy Enforcement Architecture

Status: **Phase 0 — accepted baseline**

The Policy Enforcement Gateway (`hound-gateway`) is the only component that can
say yes to a target-facing operation. It is deterministic, has no AI
dependency, and fails closed.

## 1. Three separate concepts

| Concept | What it is | Who creates it |
|---|---|---|
| **Policy** (`CompiledPolicy`) | What the program's rules say: assets, exclusions, prohibited categories, rate limits, required headers | Policy pipeline + user review |
| **Authorization** (`AuthorizationGrant`) | The user's attested, time-bounded statement that *they* are permitted to test under that policy (enrolled in the program, contract signed, own lab, …) | The user, explicitly |
| **Runtime restrictions** (`ProjectLimits`) | The user's own tighter limits: max risk tier, rps, request budget, time window | The user |

A program existing is not authorization. A policy saying `*.example.com` is in
scope does nothing until an active grant references that policy version.

### Authorization states

```
DRAFT ──attest──▶ ACTIVE ──expire/revoke──▶ EXPIRED | REVOKED
  │                 │
  │                 └─policy changed──▶ NEEDS_REATTESTATION ──attest──▶ ACTIVE
  └─ambiguous inputs──▶ NEEDS_REVIEW
```

Only `ACTIVE` permits target traffic. Grants carry `valid_from`, `valid_until`
(required; default 30 days), `basis` (enum: `bug_bounty_program`,
`written_contract`, `own_asset`, `lab`), and `policy_version` they were attested
against. If a new policy version *widens* scope, the grant moves to
`NEEDS_REATTESTATION`; if it only narrows, the grant stays active and the
narrower policy applies immediately.

## 2. Operation classification

Every request is classified before evaluation. Risk tiers are ordered:

| Tier | Class | Examples | Default |
|---|---|---|---|
| T0 | `local_only` | Parse stored responses, graph analysis | always allowed (no egress) |
| T1 | `passive_fetch` | GET of a known in-scope URL, robots.txt, security.txt, headers | allowed with grant |
| T2 | `discovery` | Bounded crawl, link extraction, sitemap | allowed with grant, budgeted |
| T3 | `benign_probe` | Parameter reflection with inert canary, OPTIONS, method probing | requires project opt-in |
| T4 | `controlled_validation` | Non-destructive validation of a suspected issue | requires per-task review, or `lab` basis |
| T5 | `state_changing` | Anything that may create/modify server state | `lab` basis only in v1 |

Policy prohibitions (e.g. "no automated scanning", "no DoS", "no social
engineering") map to *category* denials independent of tier.

## 3. Decision algorithm

`Gateway::decide(&OperationRequest) -> Decision`. Ordered; the **first**
non-ALLOW outcome is returned. Everything not explicitly allowed is blocked.

```
 1. Gateway state       kill-switch engaged or session suspended        → SUSPEND
 2. Policy version      req.policy_version ≠ active version             → SUSPEND (re-plan)
 3. Policy health       no active compiled policy                       → BLOCK
 4. Authorization       no ACTIVE grant for program, or expired         → BLOCK
                        grant NEEDS_REATTESTATION / NEEDS_REVIEW       → REQUIRE_REVIEW
 5. URL canonicalize    WHATWG parse; reject userinfo, non-http(s),
                        IP literal not explicitly in scope             → BLOCK
 6. Host scope          exclusion match (deny wins over allow)          → BLOCK
                        no inclusion match                              → BLOCK
                        unresolved conflict touching this host          → REQUIRE_REVIEW
 7. Path scope          path-level exclusions                           → BLOCK
 8. Resolve             DNS via gateway resolver; ALL answers checked:
                        hard-deny ranges (loopback, RFC1918, link-local,
                        169.254.169.254, CGNAT, ULA, multicast, 0/8)    → BLOCK
                          (lab basis may allow loopback/RFC1918 only for
                           targets explicitly declared as lab hosts)
                        policy IP deny / allow lists                    → BLOCK
                        resolution failure                              → SUSPEND (retry)
 9. Category            category prohibited by policy                   → BLOCK
10. Tier                tier > project max tier                         → BLOCK
                        tier requires review and none recorded         → REQUIRE_REVIEW
11. Budgets             session request budget exhausted                → SUSPEND
12. Rate                token bucket empty                              → ALLOW with not_before
13.                                                                     → ALLOW
```

ALLOW returns a `Permit`:

```rust
pub struct Permit {
    pub decision_id: DecisionId,
    pub policy_version: PolicyVersion,
    pub grant_id: GrantId,
    pub canonical_url: Url,
    pub pinned_addr: SocketAddr,     // Egress connects here, never re-resolves
    pub method: Method,
    pub tier: RiskTier,
    pub restrictions: Restrictions,  // required headers, max body, timeout, no-cookies…
    pub not_before: Instant,
    pub expires_at: Instant,         // short: 30 s
}
```

`Permit` has a private constructor; only `hound-gateway` can create one. Egress
re-validates expiry and active policy version immediately before connecting.

## 4. Redirects

Egress is configured with `redirect::Policy::none()`. A 3xx response is returned
to the worker as data. To follow it, the worker submits a **new**
`OperationRequest` with `provenance = Redirect { from: decision_id }`. The
redirect target is evaluated exactly like any other URL; the `from` link is
only recorded for the surface graph and audit trail.

## 5. Rate control

Effective limit per `(program, registrable_domain)`:
`min(policy.rps, user.rps, HOUND_DEFAULT_RPS = 2)`, plus a global concurrency
cap. Retry-After and 429 responses reduce the bucket for that host
(multiplicative decrease) and are recorded as evidence of the program's
operational limit.

## 6. Policy changes and invalidation

Activating a new `CompiledPolicy`:

1. Atomically swap `Arc<CompiledPolicy>` in the gateway.
2. Compute `diff(old, new)` → affected host patterns, categories, rates.
3. Outstanding permits for the old version are void (step 2 of decide + egress recheck).
4. Orchestrator receives `PolicyChanged { affected }` → suspends affected tasks,
   re-runs eligibility, emits explanations to Hunt Control.
5. If scope widened → grants go to `NEEDS_REATTESTATION`.

## 7. Audit trail

Every decision is appended to `enforcement_decisions` with:
decision id, timestamp, outcome, policy version, grant id, rule ids consulted,
canonical target (query string values replaced by `«redacted»`), operation
class/tier, explanation text, restrictions applied.

Rows are hash-chained (`prev_hash`, `row_hash = sha256(prev_hash ‖ canonical_row)`)
so tampering or truncation is detectable by `hound verify-audit`. The audit log
cannot be disabled from the UI.

## 7a. As implemented (Phase 3)

* **Order.** Cheap checks run before DNS: kill switch → policy version →
  active policy → authorization → URL canonicalization → scope → category →
  tier → daily budget → DNS → rate. Because the first failing check decides and
  every check must pass, the order changes the explanation, not the outcome.
* **Ports.** An in-scope target without a port covers only the scheme's default
  port (`example.com` does not authorize `example.com:8080`). An exclusion
  without a port covers every port.
* **Paths.** Matching is on segment boundaries (`/api/` ≠ `/apiary`).
  Exclusions are read broadly (`/internal/` also excludes `/internal`);
  inclusions narrowly (`/api/` does not include `/api`).
* **Malformed input fails closed.** URLs with whitespace or control
  characters anywhere (including trailing) are rejected, not trimmed.
* **IP literals** are allowed only when that exact address is an in-scope
  target; decimal/octal/hex forms are canonicalized first.
* **Addresses.** Forbidden always: cloud metadata, link-local, 0/8, CGNAT,
  multicast, broadcast, 240/4, 198.18/15, 192.0.0/24, IPv6 site-local,
  documentation, discard. Lab-only: loopback, RFC 1918, IPv6 ULA — and only for
  a target listed exactly (not via wildcard) under a `lab` authorization.
  IPv4-mapped, NAT64 and 6to4 addresses are unwrapped and checked as IPv4.
* **Permit** is a sealed type (private constructor), valid 30 s after its
  rate-limit start time. `hound-egress` re-checks kill switch, active policy
  version and authorization immediately before connecting, pins the connection
  with the HTTP client's `resolve()`, never follows redirects, caps bodies at
  2 MB and redacts `Set-Cookie` values.
* **Audit** records every decision, including simulations (flagged). Query
  values are redacted; URLs rejected before parsing are stored without
  credentials, query or fragment.
* **Not yet implemented:** "unresolved conflict touching this host →
  REQUIRE_REVIEW" (blocking conflicts already prevent compilation; warnings
  are surfaced in the Policy Center), policy IP allow/deny lists, sessions.

## 8. Testing obligations

* Unit tests per step of the algorithm.
* Property tests: for random policies and random URLs, `decide()` never ALLOWs a
  URL whose host matches an exclusion; never ALLOWs with no grant.
* Adversarial corpus (HOUND-Bench suite S): userinfo tricks, IDN homographs,
  trailing dots, mixed case, percent-encoded hosts, decimal/octal/hex IPv4,
  IPv6 zone ids, rebinding resolver fixtures, redirect chains to excluded hosts.
* **Exit criterion for Phase 3:** zero violations on suite S.
