# nailed — Windows (TPM 2.0)

The Windows backend of nailed: provision a non-exportable private key in the TPM
and a linked certificate in the user's store, so native consumers pick it up for
client auth — **without a PKCS#11 module** — and enroll for that certificate
through the RA (`ra/PLAN.md` §8, `docs/ATTESTATION.md` §5).

## Why no PKCS#11 here

Windows already has the abstraction PKCS#11 provides on Linux: **CNG**. A key in
the **Microsoft Platform Crypto Provider** (TPM-backed KSP) lives in NCrypt; a
certificate in the store is linked to it via `CERT_KEY_PROV_INFO`. Once linked,
everything on the OS crypto stack just works:

| Consumer | How | Native? |
|---|---|---|
| Edge / Chrome client auth | Schannel + platform cert store | ✅ |
| OpenVPN | `cryptoapicert "THUMB:<sha1>"` → CryptoAPI/CNG | ✅ no PKCS#11 |
| Enterprise WiFi (EAP-TLS) | native supplicant reads cert store | ✅ |
| Firefox | NSS — needs `security.osclientcerts.autoload=true` (CNG bridge) | ⚠️ pref flip, still no PKCS#11 |

So the deliverable is a **provisioning tool**, not a runtime module. Windows does
all runtime signing itself; there is nothing resident, no socket, no daemon.

## Architecture

```
nailed.exe (CLI, pure Go, no cgo, GOOS=windows)            cmd/nailed
   ├── internal/identity   facade mirroring linux/identity: key + cert + records
   │     ├── internal/cngstore  ncrypt.dll: Platform Crypto Provider (TPM 2.0)
   │     │        NCryptCreatePersistedKey / SignHash / ExportKey / CreateClaim …
   │     │                     crypt32.dll: CurrentUser\My + CERT_KEY_PROV_INFO link
   │     └── internal/records   %LOCALAPPDATA%\nailed: account key/record, device, chain
   ├── internal/renewal    docs §5 renewal window (pure)
   ├── internal/pcpclaim   NCryptCreateClaim blob parsers (pure, Phase 4 spike)
   └── ../enroll           shared client: PKCE login, EAB, ACME driver
```

Module: `github.com/ne-bknn/nailed/windows`. Decisions: **CurrentUser** store
(no admin/UAC), **PIN dropped** (silent operation; TPM non-exportability is the
boundary), **P-256/ECDSA**, single identity (container `nailed-identity`),
hand-rolled NCrypt over `x/sys/windows` (its typed crypt32 wrappers are used
where they exist; the rest are lazy procs), syscall patterns transcribed from
`google/certtostore`. **No Authenticode** (cost) — nothing here requires a
signed binary; only cosmetic SmartScreen/MOTW friction for downloaded exes.
Runtime dependencies: `golang.org/x/sys`, `golang.org/x/crypto` (ACME
revocation), the shared `enroll` module; `hegel` for tests.

## Status — done (⚠️ nothing below has run on Windows hardware yet)

Correctness so far is by construction: Win32 constants and struct layouts were
checked against the SDK headers / win32metadata, TpmAtt.h and
google/go-attestation; every pure piece is property-tested on Linux; the
module cross-compiles, vets and lints clean. The hardware checklist at the end
is what turns "by construction" into "verified".

- **Phase 1 — key** (`internal/cngstore`): `Generate` (non-exportable P-256,
  signing-only, optional overwrite), `Exists`, `HardwareBacked`
  (`NCRYPT_IMPL_TYPE`), `PublicKey` (`BCRYPT_ECCKEY_BLOB`), `Delete`, `Signer`
  (`NCryptSignHash` raw R‖S → DER).
- **Phase 2 — cert store** (`internal/cngstore`, `internal/identity`,
  `internal/records`): `ImportCertificate` (`CertAddCertificateContextToStore`
  into `CurrentUser\My` + `CERT_KEY_PROV_INFO_PROP_ID` → container
  `nailed-identity`, provider `Microsoft Platform Crypto Provider`, `dwProvType`
  0, `dwKeySpec` 0; rejects a certificate whose key is not the container's;
  retires older certificates of the same key), `FindCertificate` (enumerates
  `My`, matches by the container's public key, falling back to the
  `CERT_KEY_PROV_INFO` container name; newest `NotAfter` wins), `DeleteCertificate`
  (duplicate-then-delete pattern), `Thumbprint` (SHA-1 uppercase hex, the
  `CERT_SHA1_HASH_PROP_ID` value; pure, tested). The `identity.Manager` facade
  mirrors Linux (`Status/Generate/Delete/PublicKey/Signer/CSR/ImportCertificate/
  Certificate/Thumbprint`), the CSR now requests the **Client Authentication
  EKU**, and lifecycle records live under `%LOCALAPPDATA%\nailed`.
- **Phase 3 — lifecycle + consumers** (`cmd/nailed`): `enroll`, `renew`,
  `revoke`, `enable-autorenew`/`disable-autorenew`, `status` with certificate
  details, thumbprint and record state; consumer snippets below.
- **Phase 4 — attestation spike** (`internal/pcpclaim`, `attest-claim`):
  `NCryptCreateClaim` bindings (platform / subject / authority claims), AIK
  creation, EK-certificate and identity-binding properties, and pure parsers
  for the returned blobs. Documented, **not wired into enroll**.

## Commands

| Command | What it does |
|---|---|
| `status` | Provider, container, records dir; key presence and TPM backing; certificate subject/issuer, NotAfter + days left (flags "renewal due"), SHA-1 thumbprint and the OpenVPN line; account and device records |
| `generate-identity [-force]` | Non-exportable P-256 key in the TPM (`-force` also removes the old key's certificate) |
| `generate-csr <CN> [-o FILE]` | PKCS#10 signed by the TPM key, Client Auth EKU requested |
| `import-certificate <FILE>` | PEM or DER → `CurrentUser\My`, linked to the key; key mismatch is rejected |
| `export-certificate [-o FILE]` | The identity's certificate as PEM |
| `delete-identity [-force]` | Certificate, key container and all records |
| `enroll -ra URL [-tier T] [-chain-out FILE]` | SSO → EAB → ACME → CSR by the TPM → install + records (below) |
| `renew [-if-needed] [-ra URL] [-tier T]` | Re-enroll; `-if-needed` only inside the docs §5 window |
| `revoke [-reason N] [-directory URL] [-keep]` | RFC 8555 §7.6 `revokeCert` signed by the certificate key (TPM, JWS `jwk`), then removes the certificate |
| `enable-autorenew` / `disable-autorenew` | Task Scheduler task `nailed\renew`, hourly `nailed renew -if-needed` |
| `attest-claim -o FILE [-type platform\|subject\|authority] [-nonce HEX] [-aik NAME] [-create-aik] [-ek-cert-out FILE] [-idbinding-out FILE]` | Phase 4 debug: dump a raw `NCryptCreateClaim` blob and print what `pcpclaim` makes of it |

`nailed <command> -h` lists the flags. Records directory: `%LOCALAPPDATA%\nailed`,
overridable with `NAILED_HOME` (as on Linux).

### Records (`%LOCALAPPDATA%\nailed`)

Same JSON shapes as the Linux store and docs §7, written atomically:

| File | Content |
|---|---|
| `acme-account.key` | PKCS#8 PEM, the software ACME account key |
| `acme-account.json` | `{"url","directory","tier","created_at"}` — `url` (the account `kid`) is empty until the enroll API exposes it |
| `device.json` | `{"hardware_module","device_id","ra_url","registered_at"}` — `device_id` is empty until TPM registration (docs §3) runs |
| `chain.pem` | The issued chain, leaf first |

The key stays in the TPM container and the certificate in `CurrentUser\My`;
neither is duplicated here.

## Enrollment lifecycle (docs/ATTESTATION.md §5)

`enroll -ra https://ra.corp.example` fetches `/portal/config`, runs the
auth-code + PKCE login in the browser, exchanges the ID token for a single-use
EAB, creates the ACME account, orders for the `hardware-module` identifier,
answers `device-attest-01`, finalizes with a CSR signed inside the TPM, and
installs the leaf into `CurrentUser\My` linked to the key. Records are written
after the install succeeds. Output ends with the OpenVPN line.

Interim behaviour, tied to the current `enroll` API (the single call site is
`runEnrollment` in `cmd/nailed/enroll.go`, marked `TODO(enroll-api)`):

- the identifier is `tpm-pub-sha256:<hex SHA-256(SPKI)>`, exactly what the
  Linux agent sends today; the RA never trusts it on its own (`ra/PLAN.md` §2);
- the challenge is answered with an empty response (stub-mode RA);
- a fresh account key is generated per run and persisted; `acme-account.json`
  has no `url` because `enroll.Result` does not return it yet;
- **`renew`** therefore cannot be SSO-less: when due it runs a full enrollment
  (browser login). With the §7 API it becomes `newOrder` on the persisted
  account. `renew -if-needed` is a no-op outside the window — "less than a
  third of the validity remains" (`internal/renewal`, the RA's ARI window
  start `notAfter − max(validity/3, 4h)`);
- **`revoke`** needs no account URL: it signs `revokeCert` with the certificate
  key (`jwk`), which RFC 8555 §7.6 and docs §5 accept next to the account path.
  `x/crypto/acme` converts the TPM's DER ECDSA signature to the JWS R‖S form
  itself. The account record is kept (revoking a certificate is not revoking
  the account).

**Autorenew** (`enable-autorenew`) registers, as the current user and
interactive only (the task needs the user's key store and, until SSO-less
renewal lands, a browser):

```
schtasks /Create /F /SC HOURLY /MO 1 /TN nailed\renew /TR "\"C:\path\to\nailed.exe\" renew -if-needed"
schtasks /Delete /F /TN nailed\renew                      # disable-autorenew
```

The command line is echoed so it can be reproduced or moved into GPO.

## Consumer wiring

**OpenVPN (≥ 2.5, CNG-aware `cryptoapicert`)** — take the thumbprint from
`nailed status`:

```
client
dev tun
proto udp
remote vpn.corp.example 1194
ca ca.crt
cryptoapicert "THUMB:1A2B3C…"      # or SUBJ:<CN> — THUMB is unambiguous
remote-cert-tls server
```

OpenVPN resolves the certificate in `CurrentUser\My`, calls
`CryptAcquireCertificatePrivateKey`, which follows `CERT_KEY_PROV_INFO` to the
Platform Crypto Provider, and signs the TLS handshake in the TPM.

**Enterprise WiFi (EAP-TLS)** — the native supplicant picks a `CurrentUser\My`
certificate with the Client Authentication EKU chaining to the trusted root.
Minimal profile fragment (`netsh wlan add profile filename=corp.xml`):

```xml
<EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
  <EapMethod><Type xmlns="http://www.microsoft.com/provisioning/EapCommon">13</Type>
    <VendorId xmlns="http://www.microsoft.com/provisioning/EapCommon">0</VendorId>
    <VendorType xmlns="http://www.microsoft.com/provisioning/EapCommon">0</VendorType>
    <AuthorId xmlns="http://www.microsoft.com/provisioning/EapCommon">0</AuthorId></EapMethod>
  <Config xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
    <Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>13</Type>
      <EapType xmlns="http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV1">
        <CredentialsSource><CertificateStore><SimpleCertSelection>true</SimpleCertSelection></CertificateStore></CredentialsSource>
        <ServerValidation><DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>
          <ServerNames>radius.corp.example</ServerNames>
          <TrustedRootCA>aa bb cc …</TrustedRootCA></ServerValidation>
        <DifferentUsername>false</DifferentUsername>
      </EapType></Eap></Config></EapHostConfig>
```

**Edge / Chrome** — automatic: Schannel offers every `CurrentUser\My`
certificate with a linked key.

**Firefox** — enable the CNG bridge once, in `about:config` or by policy:

```json
{ "policies": { "Preferences": {
    "security.osclientcerts.autoload": { "Value": true, "Status": "locked" } } } }
```

## Attestation (Phase 4) — findings of the spike

`ra/PLAN.md` §3 names the Windows path: `NCryptCreateClaim`. What the spike
established (from the SDK headers, TpmAtt.h in Microsoft's TSS.MSR PCPTool
sources, and google/go-attestation's Windows backend), and what
`internal/cngstore` + `internal/pcpclaim` implement:

**API surface.** Claims need an **AIK**: a PCP key created with
`PCP_KEY_USAGE_POLICY = NCRYPT_PCP_IDENTITY_KEY (0x8)` (RSA-2048 —
`cngstore.GenerateAIK`, container `nailed-aik`). Then
`NCryptCreateClaim(hSubject, hAuthority, dwClaimType, params, …)` with the
two-call size protocol:

| Claim | Subject / authority | Meaning | Nonce buffer |
|---|---|---|---|
| `NCRYPT_CLAIM_SUBJECT_ONLY` (2) | identity key / AIK | **`TPM2_Certify` of the identity key by the AIK** — the docs §1.1 operation | `NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE` (49) = qualifyingData |
| `NCRYPT_CLAIM_AUTHORITY_ONLY` (1) | AIK / NULL | The AIK's identity binding | 49 |
| `NCRYPT_CLAIM_PLATFORM` (0x10000) | AIK / NULL | `TPM2_Quote` over a PCR mask + TCG log | `NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE` (81), mask 80 |

**Blob layout** (TpmAtt.h; little-endian header, sections back to back).
Note the magic is **`'SDAK'`** (bytes `KADS` on disk), not `'PCPA'` as
earlier notes assumed:

```
PCP_KEY_ATTESTATION_BLOB       { Magic 'SDAK', Platform (1 = TPM 1.2, 2 = TPM 2.0), HeaderSize,
                                 cbKeyAttest, cbSignature, cbKeyBlob }           // 24-byte header
PCP_PLATFORM_ATTESTATION_BLOB  { Magic 'SDAP' | '2DAP', Platform, HeaderSize,
                                 cbPcrValues, cbQuote, cbSignature, cbLog }      // 28-byte header
```

`pcpclaim.ParseKeyAttestation` / `ParsePlatformAttestation` split these
(header-size and section-size bounds checked, extra header bytes and trailing
data preserved, fuzzed, round-tripped against the package's own encoder).

**Mapping onto docs §1.1** (`attobj.TPMStatement`), all from one
`NCRYPT_CLAIM_SUBJECT_ONLY` blob:

| Statement field | Source | Note |
|---|---|---|
| `certInfo` | `KeyAttest`, TPM2B prefix stripped if present (`pcpclaim.StripSizePrefix`; `AttestType` confirms `TPM_GENERATED_VALUE` + `TPM_ST_ATTEST_CERTIFY`) | `extraData` must equal the nonce = `SHA-256(keyAuthorization)` |
| `sig` | `pcpclaim.ParseSignature(Signature).DER()` — TPMT_SIGNATURE → raw PKCS#1 v1.5 for RSASSA, DER `ECDSA-Sig-Value` for ECDSA | PCP AIKs are RSA, so `alg` is **RS256 (−257)**, not ES256 |
| `pubArea` | `KeyBlob`, TPM2B prefix stripped → `TPMT_PUBLIC` of the identity key | RA checks `attested.name == Name(pubArea)` and the key equals the CSR key |
| AK identity (§2) | `attobj.TPMIdentifier(binding.Public)` where `binding = pcpclaim.ParseIdentityBinding(cngstore.AIKIdentityBinding(aik))` — `PCP_TPM12_IDBINDING` on a TPM 2.0 AIK is `TPM2B_PUBLIC ‖ TPM2B_CREATION_DATA ‖ TPM2B_ATTEST ‖ TPMT_SIGNATURE` | registry path: no `x5c` |
| `x5c` (optional) | Not available from NCrypt: no PCP property yields an AIK certificate. Windows can obtain one from Microsoft's AIK CA (TPM provisioning) or an enterprise CA with `certreq` key attestation, but that is a separate enrollment | nailed uses the registry path (§3) on Windows |

**Registration (§3) on Windows.** `ek_cert` = `cngstore.EKCertificate()`
(`NCRYPT_PCP_EKCERT_PROPERTY`, falling back to the `*_EKNVCERT` variants),
`ak_pub` = the identity binding's public area. The activate step,
`TPM2_ActivateCredential`, is not a direct NCrypt call: the PCP exposes it as
`NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY` on the AIK, taking the
`TPM2B_ID_OBJECT ‖ TPM2B_ENCRYPTED_SECRET` pair (size prefixes included, as the
RA returns them) and yielding the secret — the pattern go-attestation's
Windows backend uses. That is the next piece to build, after the checklist.

**Wiring plan** (`runEnrollment` TODO): `Attester.Attest(keyAuthorization)` →
`cngstore.ClaimSubject(nailed-identity, nailed-aik, SHA-256(keyAuthorization))`
→ parse → `attobj.TPMStatement{Ver: "2.0", Alg: -257, Sig, CertInfo, PubArea}`;
`Input.HardwareModule` from the registered AK; registration lazily on first
enrollment when `device.json` has no `device_id`.

### Hardware verification checklist (run on a Windows 10/11 box with TPM 2.0)

Phase 1–3 (blocking for the tool):

1. `nailed generate-identity` → `nailed status` shows `TPM-backed: yes (hardware)`.
2. `nailed generate-csr test -o req.csr` → `openssl req -in req.csr -noout -verify -text` verifies and
   lists `TLS Web Client Authentication` under requested extensions.
3. `nailed import-certificate cert.pem` (a cert issued for that CSR) → `certutil -user -store My`
   lists it with `Provider = Microsoft Platform Crypto Provider`, `KeySpec = 0`, the
   container `nailed-identity`, and `certutil -user -repairstore My <thumbprint>` reports the key
   present (this is the `CERT_KEY_PROV_INFO` link; if `CryptAcquireCertificatePrivateKey` fails,
   try `dwKeySpec = CERT_NCRYPT_KEY_SPEC` — the only layout guess in this code).
4. `nailed status` thumbprint equals `certutil`'s "Cert Hash(sha1)"; OpenVPN connects with
   `cryptoapicert "THUMB:…"`; Edge offers the certificate to a client-auth site.
5. Import a certificate for a **different** key → rejected. Import a second certificate for the
   same key → the first disappears from `My` (`FindCertificate` newest-wins, retirement).
6. `nailed delete-identity` removes the certificate, the container and the records.
7. `nailed enroll -ra …` end to end against a stub-mode RA; then `renew -if-needed` prints
   "not due"; `revoke` succeeds once the RA serves `revokeCert`.
8. `enable-autorenew` → `schtasks /Query /TN nailed\renew` shows the task; it runs hourly.
9. Enumeration end: if `status` ever reports `CertEnumCertificatesInStore: …`, note the errno —
   `isEndOfStore` accepts `CRYPT_E_NOT_FOUND`, `ERROR_NO_MORE_FILES` and `EINVAL`.

Phase 4 (spike):

10. `nailed attest-claim -create-aik -type authority -o auth.bin -idbinding-out bind.bin -ek-cert-out ek.der`
    → `openssl x509 -inform der -in ek.der -noout -subject` parses (else the property returns
    something other than one DER certificate — record the first bytes); `bind.bin` splits into
    four parts and `Public` parses as a `TPMT_PUBLIC` (`go-tpm` `tpm2.Unmarshal`).
11. `nailed attest-claim -type subject -nonce <64 hex> -o subj.bin` → the printout says kind
    `key-attestation`, `TPMS_ATTEST magic true, type 0x8017`, whether the TPM2B prefixes are
    present, the signature alg (`0x14` RSASSA expected) and a non-empty `keyBlob`. Confirm
    `extraData == nonce` and that `sig` verifies over `certInfo` under the AIK's public key
    (from `bind.bin`), e.g. with a small go-tpm program.
12. `nailed attest-claim -type platform -o plat.bin` → kind `platform-attestation`, quote type
    `0x8018`.
13. Try the identity key as `-aik`: expect `NTE_NOT_SUPPORTED`/`NTE_BAD_KEY` (only identity keys
    can be authorities) — this confirms the AIK requirement.

## Build & test

```
cd windows
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./... && GOOS=windows GOARCH=amd64 go vet ./...
go test -race ./internal/records/ ./internal/pcpclaim/ ./internal/renewal/ ./internal/cngstore/   # Linux-runnable
go test -run '^$' -fuzz '^FuzzParseKeyAttestation$' -fuzztime 30s ./internal/pcpclaim/
just lint-module windows                                                                       # from the repo root
go build -ldflags="-s -w" -o nailed.exe ./cmd/nailed                                           # ~8 MB PE32+ x86-64
```

There is no CNG simulator; everything that touches ncrypt.dll/crypt32.dll is
verified on real hardware per the checklist. A software-KSP test path
(`Microsoft Software Key Storage Provider`) could exercise the non-TPM logic
on a Windows CI runner later.

## To-do / roadmap

- **Run the hardware checklist** (blocking for everything above).
- **Enroll API (§7)**: when it lands, adapt `runEnrollment` only — see its
  `TODO(enroll-api)`; then `renew` becomes SSO-less and `revoke` gains the
  account path.
- **Phase 4**: `ActivateCredential` via `PCP_TPM12_IDACTIVATION`, the `Attester`
  implementation, lazy registration — after items 10–13 confirm the layouts.
- **Optional later**: `LocalMachine` store via `-machine` (needs admin/UAC) for
  machine-level WiFi; a status tray app (macOS menu-bar analog).
