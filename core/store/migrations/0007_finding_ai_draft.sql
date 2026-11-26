-- HOUND schema v7 (Auto mode): an optional AI-drafted submission narrative for
-- a finding. It is advisory text only; it never sets or changes a finding's
-- state, severity or verification (those remain rule- or person-driven).
ALTER TABLE findings ADD COLUMN ai_draft TEXT;
