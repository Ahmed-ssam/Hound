-- HOUND schema v5 (Phase 7): evidence, findings and their verification.
-- The v1 tables were never written, so they are replaced rather than altered.
--
-- Invariant (DATA_MODEL §3): a finding can only be `verified` when its most
-- recent verification record says `verified` and came from a deterministic
-- rule or a person. An AI-only judgement can never verify — enforced here, so
-- it holds even if application code has a bug.

DROP TABLE IF EXISTS verification_records;
DROP TABLE IF EXISTS finding_evidence;
DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS evidence;

CREATE TABLE evidence (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    task_id         TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    observation_id  TEXT REFERENCES observations(id) ON DELETE SET NULL,
    decision_id     TEXT NOT NULL,            -- gateway decision that permitted the request
    evidence_type   TEXT NOT NULL CHECK (evidence_type IN ('http_exchange')),
    target          TEXT NOT NULL,
    summary         TEXT NOT NULL,
    blob_key        TEXT NOT NULL,            -- sha256 of the scrubbed exchange
    redactions      INTEGER NOT NULL,         -- replacements made by the scrubber
    collected_at    TEXT NOT NULL,
    UNIQUE (project_id, observation_id, blob_key)
);
CREATE INDEX idx_evidence_observation ON evidence(observation_id);

CREATE TABLE findings (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,            -- observation kind, e.g. redirect.open
    title           TEXT NOT NULL,
    target          TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN
                      ('needs_review','suspected','strong_evidence','verified',
                       'informational','false_positive','closed')),
    severity        TEXT NOT NULL CHECK (severity IN ('none','low','medium','high','critical')),
    confidence      REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    dedup_key       TEXT NOT NULL,
    description     TEXT NOT NULL,
    impact          TEXT NOT NULL,
    remediation     TEXT NOT NULL,
    limitations     TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE (project_id, dedup_key)
);
CREATE INDEX idx_findings_project_state ON findings(project_id, state);

CREATE TABLE finding_evidence (
    finding_id   TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_id  TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    role         TEXT NOT NULL CHECK (role IN ('supports','contradicts','context')),
    PRIMARY KEY (finding_id, evidence_id)
);

CREATE TABLE verification_records (
    id            TEXT PRIMARY KEY,
    seq           INTEGER NOT NULL,           -- order within the finding
    finding_id    TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    from_state    TEXT NOT NULL,
    to_state      TEXT NOT NULL,
    method        TEXT NOT NULL,              -- rule id (e.g. R-REDIRECT-1@1), or 'manual'
    method_kind   TEXT NOT NULL CHECK (method_kind IN ('deterministic','manual','ai_advisory')),
    confidence    REAL NOT NULL,
    note          TEXT,
    limitations   TEXT,
    actor         TEXT NOT NULL CHECK (actor IN ('system','user')),
    created_at    TEXT NOT NULL,
    UNIQUE (finding_id, seq),
    -- an AI-only judgement can never produce 'verified'
    CHECK (NOT (to_state = 'verified' AND method_kind = 'ai_advisory')),
    -- a person verifies; a rule is the system
    CHECK (NOT (method_kind = 'manual' AND actor <> 'user')),
    CHECK (NOT (method_kind = 'deterministic' AND actor <> 'system'))
);

-- Records are an append-only history.
CREATE TRIGGER verification_records_no_update BEFORE UPDATE ON verification_records
BEGIN
    SELECT RAISE(ABORT, 'verification records are append-only');
END;
CREATE TRIGGER verification_records_no_delete BEFORE DELETE ON verification_records
WHEN EXISTS (SELECT 1 FROM findings WHERE id = OLD.finding_id)
BEGIN
    SELECT RAISE(ABORT, 'verification records are append-only');
END;

-- A finding is never created already verified.
CREATE TRIGGER findings_insert_not_verified BEFORE INSERT ON findings
WHEN NEW.state = 'verified'
BEGIN
    SELECT RAISE(ABORT, 'a finding cannot be created as verified');
END;

-- Becoming verified requires the latest record to be a non-AI verification.
CREATE TRIGGER findings_verified_requires_record BEFORE UPDATE OF state ON findings
WHEN NEW.state = 'verified' AND OLD.state <> 'verified'
BEGIN
    SELECT RAISE(ABORT, 'verified requires a deterministic or manual verification record')
    WHERE NOT EXISTS (
        SELECT 1 FROM verification_records v
        WHERE v.finding_id = NEW.id
          AND v.to_state = 'verified'
          AND v.method_kind IN ('deterministic', 'manual')
          AND v.seq = (SELECT MAX(seq) FROM verification_records WHERE finding_id = NEW.id)
    );
END;
