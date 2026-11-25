-- HOUND schema v3 (Phase 5): investigation tasks belong to a project and
-- outlive individual runs. The v1 tables were never written to, so they are
-- replaced rather than altered.

DROP TABLE IF EXISTS task_dependencies;
DROP TABLE IF EXISTS tasks;

CREATE TABLE tasks (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    session_id      TEXT REFERENCES sessions(id) ON DELETE SET NULL,  -- last run that touched it
    category        TEXT NOT NULL,
    tier            INTEGER NOT NULL CHECK (tier BETWEEN 1 AND 5),
    target_node     TEXT REFERENCES surface_nodes(id) ON DELETE SET NULL,
    target_label    TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN
                      ('planned','eligible','queued','running','blocked','needs_review',
                       'deferred','succeeded','failed','cancelled','skipped')),
    priority        REAL NOT NULL,
    est_cost        REAL NOT NULL,
    explanation     TEXT NOT NULL,            -- JSON Explanation (factors + summary + eligibility)
    provenance      TEXT NOT NULL,            -- planner | user | ai_suggestion
    policy_version  TEXT,
    dedup_key       TEXT NOT NULL,
    result_json     TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    started_at      TEXT,
    ended_at        TEXT,
    UNIQUE (project_id, dedup_key)
);
CREATE INDEX idx_tasks_project_state ON tasks(project_id, state, priority DESC);

CREATE TABLE task_dependencies (
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    depends_on  TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    PRIMARY KEY (task_id, depends_on)
);
