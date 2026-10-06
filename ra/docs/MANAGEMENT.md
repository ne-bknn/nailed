# Central VPN identity

The optional `management.url` / `management.token` configuration connects
this RA to the management-server identity API. Administration continues to
use management's local WebAuthn login. Device owners continue to use the
RA's configured OIDC issuer.

After verifying an OIDC token, the RA sends `name`, `preferred_username`,
`email`, and `email_verified` through `PUT /api/ra/people`, together with the
configured issuer and verified subject. These are management UI labels;
identity remains anchored to `(issuer, subject)`. Neither enabled flags nor
central group memberships change. No raw token or arbitrary claims are stored.
The shared enrollment client requests `openid profile email`.

Profile publication is best effort with a two-second timeout. A failure is
logged and retried on the next verified SSO request; there is no profile queue
or directory sync worker. Existing users remain without labels until such a
request. SSO-less certificate renewals preserve the last received labels;
they do not fetch IdP claims. Missing claims in a later verified token clear
the previous values. Management records when it last received the profile.

Before signing, the RA registers the attested hardware device with
`PUT /api/ra/devices/{id}`. Management returns a stable device CN and reserved
IPv4 address. The RA persists that assignment in `management_devices`,
rejects disabled identities or changed assignments, and passes the assigned
CN to OpenBao. `certificates.subject` remains the owner's OIDC subject for
portal authorization; it is no longer necessarily the certificate CN.

After signing, the public PEM is persisted with the local certificate row.
Publication through `PUT /api/ra/devices/{id}/certificates/{serial}` is best
effort in the request path and retries at startup and every minute. The
worker uses the certificate table as its durable pending list. It does not
need a queue, separate service, or shared database. Revocation changes the
row's status, making it pending again. A stale acknowledgment cannot mark
a newer revocation synchronized.

```yaml
management:
  url: https://vpn-management.example.com
  token: <random service token configured in management>
```

`NAILED_RA_MANAGEMENT_URL` and `NAILED_RA_MANAGEMENT_TOKEN` are equivalent.
The management service stores the token's SHA-256 hash and the exact trusted
OIDC issuer. HTTPS is required except loopback development. Configure
OpenBao roles to honor the provided common name; the RA checks the issued
certificate and rejects a mismatched CN.

The RA remains usable without integration when both settings are empty.
Enabling it pins this database to its configured issuer in
`management_identity`. Confirm the issuer matches existing accounts before
first enablement. Subsequent issuer changes fail startup until an explicit
identity migration. Central ownership changes are rejected; moving a device
to a different person needs an explicit migration rather than re-registration.

Existing user-CN certificates are not backfilled. Re-enroll devices to obtain
centrally assigned device-CN certificates. Management identity enforcement
rejects unknown CNs, so coordinate that switch with re-enrollment. The reserved
IP and memberships are central records only at this stage: CCD and firewall
snapshot delivery still need implementing.

Inspect unsynchronized certificate state directly:

```sql
SELECT serial, device_id, status, management_synced_status
FROM certificates
WHERE management_pem IS NOT NULL
  AND management_synced_status IS DISTINCT FROM status;
```

Inspect `management_devices` for the local-to-central ID/CN/IP binding.
Publication errors are logged and retry without reissuing certificates.
A management outage blocks new signing; already completed orders remain
available. Keep CRL validation enabled on OpenVPN: central readiness is a
device-level check and does not replace verification of individual certs.

For the complete wire contract and administrative API, see
`management-server/docs/identity.md` in the sibling management repository.
