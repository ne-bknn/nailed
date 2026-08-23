-- Initial RA schema (PLAN.md §6): ACME protocol state + registry/lifecycle.
-- Enum-ish text CHECKs mirror the constants in internal/domain.
-- OpenBao stays the source of truth for cert bytes and the CRL; `certificates`
-- is the queryable index.

CREATE TABLE acme_accounts (
    id         text PRIMARY KEY,
    jwk        jsonb NOT NULL,
    thumbprint text NOT NULL UNIQUE,
    subject    text NOT NULL,
    tier       text NOT NULL CHECK (tier IN ('tier1', 'tier2')),
    status     text NOT NULL CHECK (status IN ('valid', 'deactivated', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX acme_accounts_subject_idx ON acme_accounts (subject);

CREATE TABLE acme_orders (
    id          text PRIMARY KEY,
    account_id  text NOT NULL REFERENCES acme_accounts (id),
    identifiers jsonb NOT NULL,
    state       text NOT NULL CHECK (state IN ('pending', 'ready', 'processing', 'valid', 'invalid')),
    csr         bytea,
    serial      text,
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX acme_orders_account_idx ON acme_orders (account_id);

CREATE TABLE acme_authorizations (
    id         text PRIMARY KEY,
    order_id   text NOT NULL REFERENCES acme_orders (id),
    identifier jsonb NOT NULL,
    status     text NOT NULL CHECK (status IN ('pending', 'valid', 'invalid', 'expired')),
    expires_at timestamptz NOT NULL
);
CREATE INDEX acme_authorizations_order_idx ON acme_authorizations (order_id);

CREATE TABLE acme_challenges (
    id                text PRIMARY KEY,
    authz_id          text NOT NULL REFERENCES acme_authorizations (id),
    type              text NOT NULL CHECK (type = 'device-attest-01'),
    token             text NOT NULL,
    key_authorization text NOT NULL,
    status            text NOT NULL CHECK (status IN ('pending', 'processing', 'valid', 'invalid')),
    validated_at      timestamptz
);
CREATE INDEX acme_challenges_authz_idx ON acme_challenges (authz_id);

CREATE TABLE acme_nonces (
    value      text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);

-- Single-use is consumed atomically:
--   UPDATE eab_credentials SET consumed_at = now()
--   WHERE key_id = $1 AND consumed_at IS NULL
CREATE TABLE eab_credentials (
    key_id      text PRIMARY KEY,
    hmac_key    bytea NOT NULL,
    subject     text NOT NULL,
    tier        text NOT NULL CHECK (tier IN ('tier1', 'tier2')),
    expires_at  timestamptz NOT NULL,
    consumed_at timestamptz
);

CREATE TABLE devices (
    id                 text PRIMARY KEY,
    owner_subject      text NOT NULL,
    platform           text NOT NULL CHECK (platform IN ('linux', 'windows', 'macos')),
    attestation_format text NOT NULL CHECK (attestation_format IN ('tpm', 'apple-appattest')),
    ak_pub             bytea,
    ek_pub             bytea,
    ek_cert            bytea,
    attested_pub       bytea,
    app_attest_key_id  text,
    proofing_state     text NOT NULL DEFAULT 'none' CHECK (proofing_state IN ('none', 'verified')),
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX devices_owner_idx ON devices (owner_subject);

CREATE TABLE certificates (
    serial            text PRIMARY KEY,
    subject           text NOT NULL,
    tier              text NOT NULL CHECK (tier IN ('tier1', 'tier2')),
    policy_oid        text NOT NULL,
    device_id         text NOT NULL REFERENCES devices (id),
    not_after         timestamptz NOT NULL,
    status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revoked_at        timestamptz,
    revocation_reason text NOT NULL DEFAULT ''
);
CREATE INDEX certificates_device_idx ON certificates (device_id);

CREATE TABLE proofing_events (
    id         text PRIMARY KEY,
    device_id  text NOT NULL REFERENCES devices (id),
    subject    text NOT NULL,
    officer    text NOT NULL,
    evidence   text NOT NULL DEFAULT '',
    outcome    text NOT NULL CHECK (outcome IN ('approved', 'rejected')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX proofing_events_device_idx ON proofing_events (device_id);
