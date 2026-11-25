-- HOUND schema v6 (Phase 8): a task may name the exact parameters to probe
-- (AI hypotheses do; planner heuristics leave it NULL and let the worker
-- choose). The worker still checks they exist on the target endpoint.
ALTER TABLE tasks ADD COLUMN params_json TEXT;
