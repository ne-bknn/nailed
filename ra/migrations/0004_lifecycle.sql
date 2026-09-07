-- Phase 3 lifecycle (docs/ATTESTATION.md §5, PLAN.md §6): the certificate
-- index learns who it was issued to (ACME account → revokeCert with kid),
-- its validity start and the RFC 9773 ARI identifier (renewalInfo lookups),
-- and records the RFC 5280 CRLReason code next to the free-text audit note.
-- Touches only certificates and acme_accounts; independent of 0003.
ALTER TABLE certificates
    ADD COLUMN account_id             text REFERENCES acme_accounts (id),
    ADD COLUMN not_before             timestamptz,
    ADD COLUMN issued_at              timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN ari_cert_id            text UNIQUE,
    ADD COLUMN revocation_reason_code int;

CREATE INDEX certificates_account_idx ON certificates (account_id);
-- "my certificates" and portal self-revoke filter by subject, then status.
CREATE INDEX certificates_subject_status_idx ON certificates (subject, status);
