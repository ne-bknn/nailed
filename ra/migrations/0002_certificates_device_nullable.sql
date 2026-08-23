-- Phase 1 issues certificates through the stub challenge, before attestation
-- exists to bind a Device (PLAN.md §10). Device binding becomes mandatory
-- again at the service layer in Phase 2.
ALTER TABLE certificates ALTER COLUMN device_id DROP NOT NULL;
