-- Phase 2 attestation (docs/ATTESTATION.md §3, §4): the device registry is
-- keyed by the hardware-module serial, TPM registration holds pending
-- credential activations, and a validated authorization records the attested
-- key and device for the finalize-time CSR check.

ALTER TABLE devices ADD COLUMN serial text UNIQUE;
ALTER TABLE devices ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

-- One row per /portal/devices/tpm/register call; spent atomically at activate:
--   UPDATE tpm_registrations SET activated_at = $now
--   WHERE id = $1 AND activated_at IS NULL AND expires_at > $now
CREATE TABLE tpm_registrations (
    id           text PRIMARY KEY,
    subject      text NOT NULL,
    platform     text NOT NULL CHECK (platform IN ('linux', 'windows')),
    ek_cert      bytea NOT NULL,
    ak_pub       bytea NOT NULL,
    secret_hash  bytea NOT NULL,
    expires_at   timestamptz NOT NULL,
    activated_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tpm_registrations_subject_idx ON tpm_registrations (subject);

ALTER TABLE acme_authorizations ADD COLUMN attested_pub bytea;
ALTER TABLE acme_authorizations ADD COLUMN device_id text REFERENCES devices (id);
