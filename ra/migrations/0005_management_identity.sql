-- Bind this RA database to one OIDC issuer when management integration is enabled.
-- Existing subject-only records inherit that issuer; changing it requires a migration.
CREATE TABLE management_identity (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 issuer text NOT NULL
);
CREATE TABLE management_devices (
 device_id text PRIMARY KEY REFERENCES devices(id),
 owner_subject text NOT NULL,
 common_name text NOT NULL UNIQUE,
 central_device_id text NOT NULL UNIQUE,
 vpn_ip text NOT NULL UNIQUE
);
-- The public certificate is retained for reliable publication after signing.
-- Rows issued before integration are deliberately not published automatically.
ALTER TABLE certificates ADD COLUMN management_pem bytea;
ALTER TABLE certificates ADD COLUMN management_synced_status text;
