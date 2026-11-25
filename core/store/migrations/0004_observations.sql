-- HOUND schema v4 (Phase 6): what analysis workers observed. Observations are
-- signals, not findings: Phase 7 verification turns them into findings.
-- Every observation lists the gateway decisions that allowed its requests.

CREATE TABLE observations (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    task_id         TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    node_id         TEXT REFERENCES surface_nodes(id) ON DELETE SET NULL,
    kind            TEXT NOT NULL,            -- stable code, e.g. header.csp_missing
    severity        TEXT NOT NULL CHECK (severity IN ('info','low','medium','high')),
    title           TEXT NOT NULL,
    detail          TEXT NOT NULL,
    target          TEXT NOT NULL,            -- canonical URL or host (query values never stored)
    evidence_json   TEXT NOT NULL,            -- decision ids, response hashes, redacted excerpts
    dedup_key       TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    UNIQUE (project_id, dedup_key)
);
CREATE INDEX idx_observations_project ON observations(project_id, severity);
CREATE INDEX idx_observations_task ON observations(task_id);
