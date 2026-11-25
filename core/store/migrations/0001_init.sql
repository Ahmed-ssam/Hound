-- HOUND schema v1
-- Conventions:
--   * ids are ULID text; timestamps are RFC 3339 UTC text
--   * JSON columns are validated by the application layer (typed structs)
--   * no secrets are ever stored in this database (see THREAT_MODEL.md, T-7)
--   * PRAGMAs (foreign_keys, WAL) are set per connection by hound-store, not here

-- (schema_migrations is created by the migration runner itself)

CREATE TABLE settings (
    key         TEXT PRIMARY KEY,
    value_json  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

-- ─── Projects & programs ────────────────────────────────────────────────
CREATE TABLE projects (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    program_name  TEXT,
    program_url   TEXT,
    platform      TEXT,                       -- free text: e.g. "HackerOne", "private", "lab"
    notes         TEXT,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
    limits_json   TEXT NOT NULL DEFAULT '{}', -- ProjectLimits
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

-- ─── Authorization ──────────────────────────────────────────────────────
CREATE TABLE authorization_grants (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    state           TEXT NOT NULL CHECK (state IN
                      ('draft','active','needs_review','needs_reattestation','expired','revoked')),
    basis           TEXT NOT NULL CHECK (basis IN
                      ('bug_bounty_program','written_contract','own_asset','lab')),
    attestation     TEXT,                     -- user's statement
    policy_version  TEXT,                     -- version attested against
    valid_from      TEXT NOT NULL,
    valid_until     TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX idx_grants_project ON authorization_grants(project_id, state);

-- ─── Policy intelligence ────────────────────────────────────────────────
CREATE TABLE policy_sources (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('url','file','paste')),
    location     TEXT,                        -- url or original filename
    label        TEXT,
    created_at   TEXT NOT NULL
);

CREATE TABLE policy_snapshots (
    id            TEXT PRIMARY KEY,
    source_id     TEXT NOT NULL REFERENCES policy_sources(id) ON DELETE CASCADE,
    content_hash  TEXT NOT NULL,              -- sha256 of raw bytes
    media_type    TEXT NOT NULL,
    title         TEXT,
    raw_blob      TEXT NOT NULL,              -- blob store key
    text_blob     TEXT,                       -- extracted text
    fetched_at    TEXT NOT NULL,
    parse_meta    TEXT NOT NULL DEFAULT '{}',
    UNIQUE (source_id, content_hash)
);

CREATE TABLE policy_rules (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,            -- scope_include, scope_exclude, prohibit_category,
                                              -- rate_limit, required_header, auth_rule, disclosure, date, note
    body_json       TEXT NOT NULL,            -- typed by kind
    extractor       TEXT NOT NULL,            -- e.g. deterministic.scope-list / ai.policy-v1 / user
    confidence      REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    review_state    TEXT NOT NULL CHECK (review_state IN ('proposed','accepted','edited','rejected')),
    widens_scope    INTEGER NOT NULL CHECK (widens_scope IN (0,1)),
    superseded_by   TEXT REFERENCES policy_rules(id),
    created_at      TEXT NOT NULL,
    reviewed_at     TEXT
);
CREATE INDEX idx_rules_project ON policy_rules(project_id, review_state);

CREATE TABLE policy_rule_evidence (
    rule_id       TEXT NOT NULL REFERENCES policy_rules(id) ON DELETE CASCADE,
    snapshot_id   TEXT NOT NULL REFERENCES policy_snapshots(id),
    span_start    INTEGER NOT NULL,
    span_end      INTEGER NOT NULL,
    passage       TEXT NOT NULL,
    PRIMARY KEY (rule_id, snapshot_id, span_start)
);

CREATE TABLE policy_conflicts (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    severity     TEXT NOT NULL CHECK (severity IN ('blocking','warning','info')),
    rule_ids     TEXT NOT NULL,               -- JSON array
    description  TEXT NOT NULL,
    resolution   TEXT,                        -- null = unresolved
    created_at   TEXT NOT NULL,
    resolved_at  TEXT
);

CREATE TABLE policy_versions (
    version       TEXT PRIMARY KEY,           -- sha256 of canonical compiled rules
    project_id    TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    compiled_json TEXT NOT NULL,
    rule_ids      TEXT NOT NULL,              -- JSON array
    parent        TEXT REFERENCES policy_versions(version),
    is_active     INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    activated_at  TEXT
);
CREATE UNIQUE INDEX idx_one_active_policy ON policy_versions(project_id) WHERE is_active = 1;

-- ─── Sessions, tasks, enforcement ───────────────────────────────────────
CREATE TABLE sessions (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    state           TEXT NOT NULL CHECK (state IN
                      ('planning','running','paused','suspended','cancelled','completed','failed')),
    policy_version  TEXT REFERENCES policy_versions(version),
    budgets_json    TEXT NOT NULL,
    stop_reason     TEXT,
    started_at      TEXT NOT NULL,
    ended_at        TEXT
);

CREATE TABLE tasks (
    id              TEXT PRIMARY KEY,
    session_id      TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    category        TEXT NOT NULL,
    tier            INTEGER NOT NULL CHECK (tier BETWEEN 0 AND 5),
    target_node     TEXT REFERENCES surface_nodes(id),
    state           TEXT NOT NULL CHECK (state IN
                      ('proposed','eligible','queued','running','blocked','needs_review',
                       'suspended','deferred','succeeded','failed','cancelled','skipped')),
    priority        REAL NOT NULL,
    est_cost        REAL NOT NULL,
    explanation     TEXT NOT NULL,            -- JSON Explanation
    provenance      TEXT NOT NULL,            -- planner | worker_follow_up | user | ai_suggestion
    policy_version  TEXT,
    decision_id     TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX idx_tasks_session_state ON tasks(session_id, state, priority DESC);

CREATE TABLE task_dependencies (
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    depends_on  TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    PRIMARY KEY (task_id, depends_on)
);

CREATE TABLE enforcement_decisions (
    id              TEXT PRIMARY KEY,
    seq             INTEGER NOT NULL UNIQUE,  -- monotonic, for hash chain
    project_id      TEXT NOT NULL,
    session_id      TEXT,
    task_id         TEXT,
    outcome         TEXT NOT NULL CHECK (outcome IN ('allow','block','require_review','suspend')),
    policy_version  TEXT,
    grant_id        TEXT,
    rule_ids        TEXT NOT NULL,            -- JSON array
    target          TEXT NOT NULL,            -- canonical, query values redacted
    operation       TEXT NOT NULL,            -- JSON {category, tier, method}
    explanation     TEXT NOT NULL,
    restrictions    TEXT NOT NULL DEFAULT '{}',
    decided_at      TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    row_hash        TEXT NOT NULL
);
CREATE INDEX idx_decisions_project_time ON enforcement_decisions(project_id, decided_at);

-- ─── Surface graph ──────────────────────────────────────────────────────
CREATE TABLE surface_nodes (
    id             TEXT PRIMARY KEY,
    project_id     TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,             -- asset, host, route, endpoint, feature, auth_boundary,
                                              -- role, resource, workflow, input, component
    canonical_key  TEXT NOT NULL,             -- normalized identity used for dedup
    label          TEXT NOT NULL,
    attrs_json     TEXT NOT NULL DEFAULT '{}',
    authz          TEXT NOT NULL CHECK (authz IN ('in_scope','out_of_scope','unknown','review')),
    confidence     REAL NOT NULL DEFAULT 1.0,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL,
    provenance     TEXT NOT NULL,             -- JSON: {source, decision_id?, evidence_id?, task_id?}
    UNIQUE (project_id, kind, canonical_key)
);

CREATE TABLE surface_edges (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    src         TEXT NOT NULL REFERENCES surface_nodes(id) ON DELETE CASCADE,
    dst         TEXT NOT NULL REFERENCES surface_nodes(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,                -- navigates, calls_api, requires_auth, owns_resource,
                                              -- workflow_next, data_flow, redirects_to
    attrs_json  TEXT NOT NULL DEFAULT '{}',
    provenance  TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    UNIQUE (src, dst, kind)
);

-- ─── Evidence & findings ────────────────────────────────────────────────
CREATE TABLE evidence (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    session_id      TEXT,
    task_id         TEXT,
    decision_id     TEXT,                     -- enforcement decision that permitted collection
    target_node     TEXT,
    category        TEXT NOT NULL,
    evidence_type   TEXT NOT NULL,            -- http_exchange, header_set, dom_snapshot, note, …
    summary         TEXT NOT NULL,
    blob_key        TEXT,                     -- content-addressed (sha256)
    content_hash    TEXT,
    redaction       TEXT NOT NULL CHECK (redaction IN ('none_needed','redacted','pending')),
    confidence      REAL NOT NULL,
    meta_json       TEXT NOT NULL DEFAULT '{}',
    collected_at    TEXT NOT NULL
);

CREATE TABLE findings (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    category        TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN
                      ('needs_review','suspected','strong_evidence','verified',
                       'informational','false_positive','closed')),
    severity        TEXT CHECK (severity IN ('none','low','medium','high','critical')),
    confidence      REAL NOT NULL,
    dedup_key       TEXT NOT NULL,
    description     TEXT,
    impact          TEXT,
    remediation     TEXT,
    limitations     TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE (project_id, dedup_key)
);

CREATE TABLE finding_evidence (
    finding_id   TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_id  TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    role         TEXT NOT NULL CHECK (role IN ('supports','contradicts','context')),
    PRIMARY KEY (finding_id, evidence_id)
);

CREATE TABLE verification_records (
    id            TEXT PRIMARY KEY,
    finding_id    TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    from_state    TEXT NOT NULL,
    to_state      TEXT NOT NULL,
    method        TEXT NOT NULL,              -- rule id, or 'manual'
    method_kind   TEXT NOT NULL CHECK (method_kind IN ('deterministic','manual','ai_advisory')),
    confidence    REAL NOT NULL,
    limitations   TEXT,
    actor         TEXT NOT NULL,              -- 'system' | 'user'
    created_at    TEXT NOT NULL,
    -- an AI-only judgement can never produce 'verified'
    CHECK (NOT (to_state = 'verified' AND method_kind = 'ai_advisory'))
);

-- ─── AI usage ───────────────────────────────────────────────────────────
CREATE TABLE ai_requests (
    id              TEXT PRIMARY KEY,
    project_id      TEXT,
    task_kind       TEXT NOT NULL,
    provider        TEXT NOT NULL,
    model           TEXT NOT NULL,
    privacy_class   TEXT NOT NULL,
    redactions      INTEGER NOT NULL DEFAULT 0,
    tokens_in       INTEGER,
    tokens_out      INTEGER,
    latency_ms      INTEGER,
    outcome         TEXT NOT NULL CHECK (outcome IN ('ok','error','refused_by_router','cache_hit')),
    created_at      TEXT NOT NULL
);

CREATE TABLE ai_cache (
    cache_key     TEXT PRIMARY KEY,           -- sha256(task_kind, model, prompt_version, input_hash, policy_version)
    task_kind     TEXT NOT NULL,
    depends_on    TEXT NOT NULL,              -- JSON: snapshot hashes / policy versions it depends on
    output_json   TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    expires_at    TEXT
);

-- ─── Application activity log (non-security) ────────────────────────────
CREATE TABLE activity_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  TEXT,
    level       TEXT NOT NULL,
    source      TEXT NOT NULL,
    message     TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
