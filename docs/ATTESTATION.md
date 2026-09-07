# Attestation and lifecycle wire contract

Status: Phase 2/3 contract. This is the binding spec between the RA
(`ra/`), the shared client (`enroll/`), and the platform agents (`linux/`,
`windows/`, macOS app). `ra/PLAN.md` is the why; this document is the what.
Shared encodings live in code in `enroll/attobj`; when the two disagree, fix
the code and this file together.

## 1. Formats and the key-authorization binding

The `device-attest-01` challenge response (draft-ietf-acme-device-attest-07
§5) carries a WebAuthn attestation object in `attObj`. Two attestation
statement formats are accepted:

| Format | Platforms | Authority | `attToBeSigned` construction |
|---|---|---|---|
| `tpm` (WebAuthn §8.3) | Linux, Windows | the device's AK, registered with the RA (§3) or certified by a chain in `x5c` | full key authorization |
| `apple-appattest` | macOS | Apple App Attest root | full key authorization |

`keyAuthorization` is the RFC 8555 §8.1 string `token "." thumbprint`.
Both formats hash it with SHA-256:

- **tpm:** `TPM2_Certify(qualifyingData = SHA-256(keyAuthorization))`, so
  `certInfo.extraData == SHA-256(keyAuthorization)`.
- **apple-appattest:** `DCAppAttestService.attestKey(clientDataHash =
  SHA-256(keyAuthorization))`, so the credCert nonce
  (`1.2.840.113635.100.8.2`) equals `SHA-256(authData ‖ SHA-256(keyAuthorization))`.

`authData` is omitted for `tpm` (draft §5: it carries browser context that
has no meaning here). Apple emits it and the client passes the object
through unchanged.

### 1.1 `tpm` statement fields

```
{ ver: "2.0", alg: -7, x5c?: [DER...], sig: bytes, certInfo: bytes, pubArea: bytes }
```

- `pubArea`: `TPMT_PUBLIC` of the **attested (leaf) key**, no size prefix.
- `certInfo`: `TPMS_ATTEST` returned by `TPM2_Certify`, no size prefix.
- `sig`: the signature over `certInfo` in the encoding
  `x509.Certificate.CheckSignature` expects for `alg` — ASN.1 DER
  `ECDSA-Sig-Value` for ES256 (the TPM's `TPMT_SIGNATURE` R/S are
  re-encoded), raw PKCS#1 v1.5 for RS256.
- `x5c`: optional (nailed relaxation of WebAuthn, which requires it). When
  present it is the AK certificate chain, leaf first, and must chain to a
  root in the RA's attestation trust store. When absent, the AK is looked
  up in the device registry by the order's `hardware-module` identifier.
  Linux uses the registry path; Windows may use either.

RA verification (WebAuthn §8.3 verification procedure + draft §5):
`certInfo.magic == TPM_GENERATED_VALUE`, `type == TPM_ST_ATTEST_CERTIFY`,
`extraData == SHA-256(keyAuthorization)`, `attested.name == Name(pubArea)`,
`sig` verifies over `certInfo` under the AK public key, `pubArea.objectAttributes`
has `fixedTPM | fixedParent | sensitiveDataOrigin | sign` and not `restricted`
(`decrypt` may be set: the Linux leaf key comes from go-tpm-keyfiles'
loadable-key template, which sets `sign | decrypt`), and the AK identity
matches the order identifier (§2). The AK itself must be
`fixedTPM | fixedParent | sensitiveDataOrigin | restricted | sign` without
`decrypt` (§3). The attested public key
(from `pubArea`) is recorded as SPKI DER; at finalize the CSR key must equal
it byte for byte.

### 1.2 `apple-appattest` statement fields

```
{ x5c: [credCert DER, intermediate DER], receipt: bytes }
```

RA verification (Apple "Validating apps that connect to your server", steps
1–9): chain `x5c` to the Apple App Attest root; nonce extension equals
`SHA-256(authData ‖ SHA-256(keyAuthorization))`; `SHA-256(credCert public
key) == authData.credentialId` (the App Attest key identifier);
`authData.rpIdHash == SHA-256(App ID)` where App ID is `<team>.<bundle>`
from RA config; `signCount == 0`; `aaguid` is `appattest` (or
`appattestdevelop` when RA config allows the development environment).

**App Attest keys cannot sign arbitrary data**, so the App Attest key is the
attested key but **not** the Secure Enclave signing key the certificate is
issued to. The client therefore adds a key binding (draft §5 permits extra
fields in the response):

```json
{
  "attObj": "<base64url attestation object>",
  "keyBinding": {
    "spki": "<base64url SubjectPublicKeyInfo DER of the SE signing key>",
    "assertion": "<base64url App Attest assertion object>"
  }
}
```

The assertion is `generateAssertion(keyId, clientDataHash = SHA-256(keyAuthorization ‖ spki))`.
RA verification (Apple "Verify the assertion"): `SHA-256(authenticatorData ‖
SHA-256(keyAuthorization ‖ spki))` verifies under the attested App Attest
public key; `authenticatorData.rpIdHash` matches; `signCount > 0`. On
success the RA records `spki` as the attested public key and the finalize
CSR check applies unchanged. Trust here is "a genuine nailed app running
on a real Secure Enclave asserts this key is SE-resident" — accepted per
PLAN.md §9.

## 2. `hardware-module` identifiers

Order identifier value: `<hwSerialNum>/<hwType OID>` (draft §4.1). The RA
validates the ABNF at newOrder (`attobj.ParseHardwareModule`) and rejects
non-conforming values as `malformed`. The nailed private arc is
`1.3.6.1.4.1.64266.2`:

| hwType OID | Platform | hwSerialNum |
|---|---|---|
| `1.3.6.1.4.1.64266.2.1` | TPM 2.0 | lowercase hex of `SHA-256(TPMT_PUBLIC of the AK)` (`attobj.TPMSerial`) |
| `1.3.6.1.4.1.64266.2.2` | App Attest | lowercase hex of the App Attest key identifier (`SHA-256` of the uncompressed P-256 point; equals `authData.credentialId`) |

The identifier must match the attestation: for `tpm` the AK that signed
`certInfo` (registered under that serial, or `x5c[0]`'s key); for
`apple-appattest` the attested key identifier. Client-asserted values never
establish identity (PLAN.md §2). Issued certificates omit the identifier by
default (privacy-preserving issuance, draft §7.4).

## 3. TPM device registration (portal, privacy-CA style)

The RA acts as the privacy CA: it proves the AK lives on the same TPM as a
vendor-certified EK via TPM2 credential activation, then registers the AK.
Both calls carry `Authorization: Bearer <OIDC ID token>` like `/portal/eab`;
the device is bound to the token's subject.

```
POST /portal/devices/tpm/register
{ "platform": "linux"|"windows",
  "ek_cert": "<base64url DER>",              # from NV 0x01C00002 (RSA) or 0x01C0000A (ECC)
  "ak_pub":  "<base64url TPMT_PUBLIC>" }     # restricted signing key, fixedTPM|fixedParent|sensitiveDataOrigin
→ 200
{ "registration_id": "...",
  "credential_blob":  "<base64url TPM2B_ID_OBJECT>",        # exactly as go-tpm credactivation.Generate returns: 2-byte size prefix included
  "encrypted_secret": "<base64url TPM2B_ENCRYPTED_SECRET>",
  "expires": "<RFC 3339>" }                                 # ~5 minutes

POST /portal/devices/tpm/register/{registration_id}/activate
{ "secret": "<base64url>" }                                 # TPM2_ActivateCredential output
→ 200
{ "device_id": "...", "hardware_module": "<serial>/1.3.6.1.4.1.64266.2.1" }
```

RA checks at register: EK certificate chains to a TPM vendor root in the
trust store (`RA_ATTEST_TPM_ROOTS`, a directory or PEM bundle); AK `pubArea`
attributes as above. At activate: constant-time compare of the secret
(hashed at rest), then upsert `devices` (owner subject, platform, `ak_pub`,
`ek_pub`, `ek_cert`, serial). Re-registering the same AK for the same
subject is idempotent. Clients strip the 2-byte size prefix when a TPM API
wants the inner bytes (go-tpm's `ActivateCredential` takes the TPM2B forms).

Errors: `401` bad token, `400` malformed, `403 {"error":"untrusted_ek"}`,
`403 {"error":"activation_failed"}`, `410` expired registration.

## 4. Challenge response and finalize

Challenge POST payload: `{"attObj": "...", "keyBinding"?: {...}}` (§1).
On rejection the RA answers the ACME problem `urn:ietf:params:acme:error:badAttestationStatement`
with a `detail` and sets the challenge and authorization `invalid`.
On success the RA stores the attested SPKI and device id on the
authorization; `finalize` rejects a CSR whose SubjectPublicKeyInfo differs
(`badCSR`). The certificate index row links the device.

## 5. Lifecycle

- **Account persistence:** the client keeps the ACME account key and `kid`
  (account URL) in its store; renewal is `newOrder` on the existing account
  with a fresh `device-attest-01` (no SSO). `newAccount` with a fresh EAB
  is only for first enrollment or after the account was revoked.
- **Renewal window:** clients renew when less than 1/3 of the validity
  remains, or when ARI says so. The RA serves ARI
  (`renewalInfo` in the directory, RFC 9773) computed from the certificate
  index: window = `[notAfter − max(1/3 validity, 4h), notAfter − max(1/6 validity, 1h)]`,
  `explanationURL` optional; a revoked certificate gets an immediate window.
- **Revocation:** `revokeCert` (RFC 8555 §7.6) accepts JWS by the issuing
  account (`kid`) or by the certificate key (`jwk`); portal
  `POST /portal/certificates/{serial}/revoke` (Bearer, own subject only);
  by device `POST /portal/devices/{id}/revoke` revokes every active
  certificate on the device and deactivates ACME accounts that only ever
  enrolled through it. All paths go through `CAGateway.Revoke` and mark the
  index row.
- **CRL:** `GET /crl` (plain HTTP, `application/pkix-crl`) serves the CA's
  DER CRL from an in-memory cache refreshed on a timer
  (`RA_CRL_REFRESH`, default 10m) with last-good on disk (`RA_CRL_CACHE_PATH`).
  A revocation triggers an immediate refresh.
- **Portal:** `GET /portal/certificates` lists the caller's certificates
  (serial, subject, tier, not_after, status, device_id).

## 6. RA configuration additions

| Variable | Meaning |
|---|---|
| `RA_ATTESTATION` | `strict` (default) or `stub` (accept unverified; logs a warning on every challenge; lab only) |
| `RA_ATTEST_TPM_ROOTS` | PEM bundle file or directory of TPM vendor EK roots |
| `RA_ATTEST_APPLE_ROOT` | override PEM for the Apple App Attest root (default: embedded) |
| `RA_ATTEST_APPLE_APP_ID` | `<teamID>.<bundleID>` for `rpIdHash` |
| `RA_ATTEST_APPLE_DEVELOPMENT` | `true` to accept the `appattestdevelop` AAGUID |
| `RA_CRL_REFRESH`, `RA_CRL_CACHE_PATH` | see §5 |

## 7. Client API (`enroll` module)

The platform agents share one enrollment driver. Hardware specifics enter
through two callbacks; nothing else in `enroll` touches a key.

```go
// Attester produces the challenge response for a key authorization.
type Attester interface {
    Attest(ctx context.Context, keyAuthorization string) (attobj.ChallengeResponse, error)
}

type Input struct {
    Directory      string
    EAB            *EAB              // first enrollment; nil when AccountURL is set
    AccountKey     crypto.Signer     // ACME account key (software, persisted by the agent)
    AccountURL     string            // kid of a persisted account; empty → newAccount with EAB
    HardwareModule attobj.HardwareModule
    Attester       Attester          // nil posts {} (only a stub-mode RA accepts that)
    NewCSR         func() ([]byte, error)
}

type Result struct {
    DER        [][]byte // leaf first
    AccountURL string   // persist for renewal
}

func Enroll(ctx context.Context, in Input) (*Result, error)
func Revoke(ctx context.Context, directory string, accountKey crypto.Signer, accountURL string, certDER []byte, reason int) error
```

Agents persist `AccountKey` + `AccountURL` + `Directory` next to the identity
(Linux: `$NAILED_HOME/acme-account.{key,json}`), and expose `renew`
(no SSO; falls back to a full `enroll` when the account is rejected) and
`revoke`. TPM agents also persist the AK blob and the registered
`hardware_module` value; registration (§3) happens lazily inside `enroll`
when no AK is stored yet.
