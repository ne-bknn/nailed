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

## Status — done, verified on the test VM

Phases 1–4 below run green on the Windows 11 test VM (`vm/`: UEFI, Secure
Boot, swtpm TPM 2.0) — `just vm smoke` drives the hardware checklist at the
end of this file, 50 checks. Win32 constants and struct layouts were checked
against the SDK headers / win32metadata, TpmAtt.h and google/go-attestation,
then corrected where Windows 11 disagrees (the attestation section says
where); the pure pieces are property-tested on Linux and pinned to real
provider output (`internal/pcpclaim/testdata`).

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
  creation, the EK certificate (NV over TBS) and identity-binding property,
  parsers for the blobs Windows 11 actually returns, and verification of the
  AIK's signatures. `attest-claim` checks a claim end to end. Documented,
  **not wired into enroll**.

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
| `NCRYPT_CLAIM_SUBJECT_ONLY` (2) | identity key / AIK | **`TPM2_Certify` of the identity key by the AIK** — the docs §1.1 operation | `NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE` (49) = qualifyingData, returned verbatim as `extraData` |
| `NCRYPT_CLAIM_AUTHORITY_ONLY` (1) | AIK / NULL | The AIK's identity binding | 49 |
| `NCRYPT_CLAIM_PLATFORM` (0x10000) | **NULL / AIK** (AIK as subject is `E_INVALIDARG`) | `TPM2_Quote` over a PCR mask; no TCG log comes back | `NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE` (81), mask 80 |

**Blob layout** — what Windows 11 25H2 returns (`internal/pcpclaim`,
fixtures in `testdata/`; TpmAtt.h describes only the innermost structure).
All headers little-endian, sections back to back:

```
subject / authority claims   28-byte container, magic 'TSAK' (bytes KAST):
  { Magic, Version = 1, Platform = 2, HeaderSize = 28,
    cbIdentityBinding, cbKeyAttestation, cbReserved }
    authority: IdentityBinding = TPM2B_PUBLIC ‖ TPM2B_CREATION_DATA ‖ TPM2B_ATTEST ‖ TPMT_SIGNATURE
               (byte-identical to the PCP_TPM12_IDBINDING property)
    subject:   KeyAttestation  = PCP_KEY_ATTESTATION_BLOB, magic 'SDAK' (bytes KADS), 24-byte header
               { Magic, Platform, HeaderSize, cbKeyAttest, cbSignature, cbKeyBlob }
                 KeyAttest = bare TPMS_ATTEST (TPM_ST_ATTEST_CERTIFY, no TPM2B prefix)
                 Signature = bare PKCS#1 v1.5 signature (no TPMT_SIGNATURE), 256 bytes
                 KeyBlob   = PCP_20_KEY_BLOB, magic 'MPCP' (bytes PCPM), cbHeader 56,
                             TPM2B_PUBLIC of the attested key at cbHeader
platform claim               24-byte header, magic 'TPLA' (bytes ALPT):
  { Magic, Version = 0, HashAlg (0x000B: the SHA-256 bank), cbSignature, cbQuote, cbPCRValues }
    Signature = TPMT_SIGNATURE (RSASSA, SHA-1), Quote = bare TPMS_ATTEST (TPM_ST_ATTEST_QUOTE),
    PCRValues = all 24 PCRs of the bank; pcrDigest = SHA-1 over the selected values
```

**The AIK signs with SHA-1.** The PCP creates identity keys as RSA-2048 with
scheme `TPM_ALG_RSASSA` / `TPM_ALG_SHA1` (see the identity binding's
`TPMT_PUBLIC`), so every certify and quote signature is PKCS#1 v1.5 over
SHA-1 — as Windows Hello's WebAuthn "tpm" statements are (`alg` −65535, RS1).
`pcpclaim.COSEAlgRSASSA` maps the scheme hash to the COSE alg.

**Mapping onto docs §1.1** (`attobj.TPMStatement`), all from one
`NCRYPT_CLAIM_SUBJECT_ONLY` blob:

| Statement field | Source | Note |
|---|---|---|
| `certInfo` | `pcpclaim.Unwrap` → `ParseKeyAttestation(…).KeyAttest`: a bare `TPMS_ATTEST` (`ParseAttest` confirms `TPM_ST_ATTEST_CERTIFY`) | `extraData` is the nonce verbatim — pass `SHA-256(keyAuthorization)` as the nonce |
| `sig` | `pcpclaim.ParseKeySignature(Signature, aik).DER()` — the section is the bare PKCS#1 v1.5 signature; the hash comes from the AIK's scheme | PCP AIKs are RSA/SHA-1, so `alg` is **RS1 (−65535)** — the RA verifier must accept it for Windows |
| `pubArea` | `pcpclaim.ParseKeyBlob(KeyBlob).PublicArea()` → `TPMT_PUBLIC` of the identity key (inside the `PCP_20_KEY_BLOB`) | RA checks `attested.name == Name(pubArea)` (`pcpclaim.ObjectName`) and the key equals the CSR key |
| AK identity (§2) | `attobj.TPMIdentifier(binding.Public)` where `binding = pcpclaim.ParseIdentityBinding(cngstore.AIKIdentityBinding(aik))` — `PCP_TPM12_IDBINDING` on a TPM 2.0 AIK is `TPM2B_PUBLIC ‖ TPM2B_CREATION_DATA ‖ TPM2B_ATTEST ‖ TPMT_SIGNATURE` | registry path: no `x5c` |
| `x5c` (optional) | Not available from NCrypt: no PCP property yields an AIK certificate. Windows can obtain one from Microsoft's AIK CA (TPM provisioning) or an enterprise CA with `certreq` key attestation, but that is a separate enrollment | nailed uses the registry path (§3) on Windows |

**Registration (§3) on Windows.** `ek_cert` = `cngstore.EKCertificate()`:
the TCG NV index (0x01C00002, then 0x01C0000A) read over TBS with go-tpm's
Windows transport, as Windows itself does — the `NCRYPT_PCP_EKCERT_PROPERTY`
/ `*_EKNVCERT` properties answer with eight pointer-sized bytes on Windows
11 and are only a last resort. `ak_pub` = the identity binding's public area. The activate step,
`TPM2_ActivateCredential`, is not a direct NCrypt call: the PCP exposes it as
`NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY` on the AIK, taking the
`TPM2B_ID_OBJECT ‖ TPM2B_ENCRYPTED_SECRET` pair (size prefixes included, as the
RA returns them) and yielding the secret — the pattern go-attestation's
Windows backend uses. That is the next piece to build, after the checklist.

**Wiring plan** (`runEnrollment` TODO): `Attester.Attest(keyAuthorization)` →
`cngstore.ClaimSubject(nailed-identity, nailed-aik, SHA-256(keyAuthorization))`
→ `pcpclaim.Unwrap` + parse → `attobj.TPMStatement{Ver: "2.0", Alg: -65535, Sig, CertInfo, PubArea}`;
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

Phase 4 (`just vm smoke` runs these; `attest-claim` prints every check):

10. `nailed attest-claim -create-aik -type authority -o auth.bin -idbinding-out bind.bin -ek-cert-out ek.der`
    → `openssl x509 -inform der -in ek.der -noout -subject` parses; the output shows the claim
    container around the identity binding and the AIK's creation attest "verifies under the AIK: true".
11. `nailed attest-claim -type subject -nonce <64 hex> -o subj.bin` → `certInfo: TPMS_ATTEST type 0x8017`,
    `matches nonce: true`, `certified name matches: true`, `public key matches the nailed-identity
    container: true`, `sig: bare RSASSA hash 0x4 … verifies under the AIK: true — docs §1.1 alg -65535`.
12. `nailed attest-claim -type platform -nonce <64 hex> -o plat.bin` → `kind platform-claim`, quote type
    `0x8018` with the nonce, `pcrDigest … matches: true`, signature verifies under the AIK.
13. The identity key as `-aik` fails inside the TPM with `TPM_RC_SCHEME` (0x80280092): only identity
    keys can be authorities.

### What the test VM corrected (2026-09-08, Windows 11 Pro 25H2 build 26200, swtpm TPM 2.0 rev 1.83)

The first `just vm smoke` — the first time this code touched ncrypt.dll —
passed phases 1–3 (so `dwKeySpec = 0` is right, no `CERT_NCRYPT_KEY_SPEC`
guess needed) and failed five checks, all fixed since:

- `status` said `TPM-backed: unknown`: `NCRYPT_IMPL_TYPE_PROPERTY` on a PCP
  *key* handle is `NTE_NOT_SUPPORTED`; the *provider* handle returns
  `NCRYPT_IMPL_HARDWARE_FLAG`. `HardwareBacked` asks the provider now.
- The EK certificate properties answered with 8 pointer-sized bytes;
  `EKCertificate` reads the NV index over TBS instead (above).
- `NCRYPT_CLAIM_PLATFORM` with the AIK as subject was `E_INVALIDARG`; it
  takes the AIK as *authority*, and returns the 'TPLA' layout, not
  `PCP_PLATFORM_ATTESTATION_BLOB`.
- Subject and authority claims are wrapped in the 'TSAK' container, the
  certify signature is bare and the key blob is a `PCP_20_KEY_BLOB`
  (layouts above); `pcpclaim` unwraps and decodes all of it and verifies
  the signatures, pinned by the captured blobs in `internal/pcpclaim/testdata`.

Still open on the contract side: the AIK's SHA-1 scheme means Windows
statements carry `alg` RS1 (−65535); docs §1.1 and the RA's TPM verifier
speak of RS256 for RSA AIKs and need to admit RS1 for the `windows` platform.
`vm/pcpprobe` is the standalone probe that established the provider's
behaviour; `just vm probe` runs it.

## Build & test

```
cd windows
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./... && GOOS=windows GOARCH=amd64 go vet ./...
go test -race ./internal/records/ ./internal/pcpclaim/ ./internal/renewal/ ./internal/cngstore/   # Linux-runnable
go test -run '^$' -fuzz '^FuzzParseKeyAttestation$' -fuzztime 30s ./internal/pcpclaim/           # also FuzzParseContainer, FuzzParsePlatformClaim, FuzzParseKeyBlob, FuzzParseAttest, FuzzParsePublic
just lint-module windows                                                                       # from the repo root
go build -ldflags="-s -w" -o nailed.exe ./cmd/nailed                                           # ~8 MB PE32+ x86-64
```

There is no CNG simulator; everything that touches ncrypt.dll/crypt32.dll is
verified on the Windows 11 test VM
(UEFI, Secure Boot, swtpm TPM 2.0) described in `vm/README.md`:
`just vm deploy`, `just vm run 'nailed status'`, `just vm smoke` (the
checklist, phases 1–4, pass/fail per item). A software-KSP test path
(`Microsoft Software Key Storage Provider`) could exercise the non-TPM logic
on a Windows CI runner later.

## To-do / roadmap

- **RS1 in the contract and the RA** (docs §1.1 / `ra/internal/attest`): the
  Windows AIK signs with SHA-1 (above).
- **Enroll API (§7)**: when it lands, adapt `runEnrollment` only — see its
  `TODO(enroll-api)`; then `renew` becomes SSO-less and `revoke` gains the
  account path.
- **Phase 4**: `ActivateCredential` via `PCP_TPM12_IDACTIVATION`, the `Attester`
  implementation (`pcpclaim` now yields certInfo / sig / pubArea directly),
  lazy registration.
- **Optional later**: `LocalMachine` store via `-machine` (needs admin/UAC) for
  machine-level WiFi; a status tray app (macOS menu-bar analog).
