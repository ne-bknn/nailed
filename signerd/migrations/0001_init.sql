CREATE TABLE issuers (
 id TEXT PRIMARY KEY,
 trust_domain TEXT NOT NULL CHECK(trust_domain IN ('vpn','management')),
 certificate_pem TEXT NOT NULL,
 key_reference TEXT NOT NULL,
 next_serial NUMERIC(48,0) NOT NULL DEFAULT 1 CHECK(next_serial>0),
 last_crl_number BIGINT NOT NULL DEFAULT 0 CHECK(last_crl_number>=0),
 enabled BOOLEAN NOT NULL DEFAULT true
);
-- The request digest covers canonical CSR, profile, issuer and requested lifetime.
-- A retry may reuse an ID only for that same digest and authenticated caller.
CREATE TABLE signing_requests (
 caller TEXT NOT NULL,
 request_id TEXT NOT NULL,
 request_digest TEXT NOT NULL CHECK(request_digest ~ '^[0-9a-f]{64}$'),
 issuer_id TEXT NOT NULL REFERENCES issuers(id),
 profile TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','issued','failed')),
 serial NUMERIC(48,0) NOT NULL CHECK(serial>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 completed_at TIMESTAMPTZ,
 error_code TEXT,
 PRIMARY KEY(caller,request_id),
 UNIQUE(issuer_id,serial)
);
CREATE TABLE certificates (
 fingerprint TEXT PRIMARY KEY CHECK(fingerprint ~ '^[0-9a-f]{64}$'),
 caller TEXT NOT NULL,
 request_id TEXT NOT NULL,
 certificate_pem TEXT NOT NULL,
 not_before TIMESTAMPTZ NOT NULL,
 not_after TIMESTAMPTZ NOT NULL,
 recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 FOREIGN KEY(caller,request_id) REFERENCES signing_requests(caller,request_id),
 UNIQUE(caller,request_id),
 CHECK(not_after>not_before)
);
CREATE TABLE revocations (
 fingerprint TEXT PRIMARY KEY REFERENCES certificates(fingerprint),
 reason INTEGER NOT NULL,
 revoked_at TIMESTAMPTZ NOT NULL,
 caller TEXT NOT NULL,
 request_id TEXT NOT NULL,
 UNIQUE(caller,request_id)
);
CREATE TABLE crls (
 issuer_id TEXT NOT NULL REFERENCES issuers(id),
 number BIGINT NOT NULL CHECK(number>0),
 this_update TIMESTAMPTZ NOT NULL,
 next_update TIMESTAMPTZ NOT NULL,
 der BYTEA NOT NULL,
 PRIMARY KEY(issuer_id,number),
 CHECK(next_update>this_update)
);
CREATE TABLE signing_audit (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 caller TEXT NOT NULL,
 operation TEXT NOT NULL,
 request_id TEXT NOT NULL,
 outcome TEXT NOT NULL,
 detail JSONB NOT NULL DEFAULT '{}',
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
