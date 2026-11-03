-- Fixed inputs survive process death between reservation and signing. No private
-- keys are stored here. Versioned inputs must remain readable across upgrades.
ALTER TABLE signing_requests ADD COLUMN request_json JSONB;
ALTER TABLE signing_requests ADD COLUMN not_before TIMESTAMPTZ;
ALTER TABLE signing_requests ADD COLUMN not_after TIMESTAMPTZ;
ALTER TABLE signing_requests ADD COLUMN profile_version INTEGER NOT NULL DEFAULT 1 CHECK(profile_version=1);
ALTER TABLE signing_requests ADD CONSTRAINT recovery_inputs CHECK
 (request_json IS NOT NULL AND not_before IS NOT NULL AND not_after>not_before);
CREATE TABLE revocation_requests (
 caller TEXT NOT NULL,
 request_id TEXT NOT NULL,
 fingerprint TEXT NOT NULL REFERENCES certificates(fingerprint),
 reason INTEGER NOT NULL CHECK(reason IN (0,1,2,3,4,5,9,10)),
 PRIMARY KEY(caller,request_id)
);
CREATE TABLE installation (
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK(singleton),
 id TEXT NOT NULL,
 roots_digest TEXT NOT NULL
);
