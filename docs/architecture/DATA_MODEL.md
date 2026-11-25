# Data Model

Status: **Phase 0 — accepted baseline**

Authoritative schema: [`core/store/migrations/0001_init.sql`](../../core/store/migrations/0001_init.sql).
This document explains the *why*.

## 1. Storage layout

```
%APPDATA%/HOUND/
  hound.db              SQLite (WAL), all structured data
  blobs/ab/cd/<sha256>  content-addressed raw bodies, policy snapshots, evidence
  logs/                 rotating application logs (no secrets, no bodies)
```

Secrets (AI API keys, test-account credentials) live in the OS credential
store (Windows Credential Manager via the `keyring` crate). The database only
stores a reference name such as `hound/ai/gemini`.

## 2. Key modelling decisions

| Decision | Reason |
|---|---|
| ULID text ids | Time-sortable, collision-free offline, readable in exports |
| Policy rules are rows, compiled policy is an immutable JSON blob keyed by its hash | Reviewable per rule; enforcement consumes a single verified artifact |
| `widens_scope` flag on rules | Compiler refuses unreviewed widening rules — the core fail-closed rule |
| Partial unique index `one active policy per project` | Impossible to have two active policies at the database level |
| Hash-chained `enforcement_decisions` | Tamper-evident audit trail |
| `CHECK` forbidding `verified` from `ai_advisory` | "AI alone can't verify" holds even if application code has a bug |
| Surface nodes unique on `(project, kind, canonical_key)` | Dedup is a constraint, not a convention |
| Bodies in blob store, not in rows | Keeps the DB small and fast; blobs deduplicate by hash |

## 3. Finding state machine

```
            ┌────────────── needs_review ◀─────────────┐
            ▼                    │                      │
 suspected ──▶ strong_evidence ──▶ verified ──▶ closed  │
     │               │               │                  │
     └──────┬────────┴───────────────┴──▶ false_positive┘ (re-open → needs_review)
            ▼
      informational ──▶ closed
```

* `verified` requires a deterministic verification rule outcome **or** a manual
  user verification (recorded as `method_kind = manual`). Never AI.
* `strong_evidence` = multiple consistent observations but no deterministic
  confirmation.
* Every transition writes a `verification_records` row.

## 4. Task state machine

```
proposed → eligible → queued → running → succeeded | failed | cancelled
    │          │                  │
    │          └→ blocked | needs_review | suspended | deferred
    └→ skipped (duplicate / below threshold — with explanation)
```

`eligible` is only reachable through a gateway decision. `suspended` tasks
return to `proposed` after a policy change and are re-evaluated.

## 5. Migrations

Embedded SQL files, applied in order inside a transaction, recorded with a
checksum in `schema_migrations`. A checksum mismatch on an applied migration
stops startup with a clear error (never silently re-applies). Backups: the app
copies `hound.db` via the SQLite backup API before applying a migration.
