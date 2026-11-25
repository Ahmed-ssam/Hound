-- HOUND schema v2 (Phase 2): rule deduplication across repeated extractions.
-- A rule's dedup_key is a canonical form of its body (see RuleBody::dedup_key);
-- the same rule found again in a new snapshot gains evidence instead of a duplicate row.

ALTER TABLE policy_rules ADD COLUMN dedup_key TEXT;
UPDATE policy_rules SET dedup_key = 'legacy:' || id WHERE dedup_key IS NULL;
CREATE UNIQUE INDEX idx_rules_dedup ON policy_rules(project_id, dedup_key);
