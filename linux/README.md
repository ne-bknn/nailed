# nailed — Linux (TPM 2.0)

The Linux backend of nailed: store a non-exportable private key in the TPM and
expose it via PKCS#11 for OpenVPN, browsers, and other consumers — with no
`tpm2-pkcs11`/`tpm2-tss` setup. The Linux analog of the macOS Secure Enclave
build, plus the one thing macOS cannot do: real TPM key attestation at
enrollment.

## Design in one paragraph

A pure-Go core talks the TPM2 wire protocol straight to `/dev/tpmrm0` (no
tpm2-tss). The signing key is created under a **deterministically re-derived
SRK** (the TCG H-2 template), so nothing is provisioned in the TPM — the wrapped
key blob lives on disk as TSS2 PEM and is loaded on demand. Unlike macOS (where
a daemon bridges an entitlement boundary), the PKCS#11 module here drives the
TPM **in-process**: the existing C Cryptoki layer links a Go `c-archive`
backend, so there is **no socket and no daemon**. Cross-process TPM arbitration
is the kernel resource manager's job.

## Architecture

```
openvpn / p11tool / browser
        │  loads
        ▼
libnailed_pkcs11.so
├── ../pkcs11/nailed_pkcs11.c      shared C Cryptoki layer (reused unmodified)
├── pkcs11/backend_linux.c         implements nailed_client.h in-process (no socket)
└── libnailedtpm.a  ◄── bridge/    Go c-archive: //export nailed_tpm_* over identity
                                     │
nailed (CLI) ─────────────────────► identity/          facade (Generate/Sign/CSR/Attest/…)
   │                                 ├── internal/tpmkey   go-tpm + go-tpm-keyfiles: leaf key, AK,
   │                                 │                     EK cert, ActivateCredential, Certify
   │                                 └── internal/store    TSS2 PEM blobs, cert/chain, device,
   │                                                       ACME account (XDG)
   └── ../enroll (shared client)     OIDC PKCE login, EAB, TPM registration, ACME with
                                     device-attest-01, ARI, revokeCert
                                                            │
                                                       /dev/tpmrm0
```

Module: `github.com/ne-bknn/nailed/linux`. Key facts: **P-256 / ECDSA only**,
single identity, SRK re-derived (zero setup), DER signatures, store at
`$NAILED_HOME` → `$XDG_CONFIG_HOME/nailed` → `~/.config/nailed`.

## Status — done ✓

- **Core (`internal/tpmkey`, `internal/store`, `identity`)**: key generation
  (P-256 under SRK, TSS2 PEM), DER ECDSA sign, public key, certificate import
  (public-key match enforced), CSR, eager PIN validation (engages TPM
  dictionary-attack lockout), status. Simulator-backed unit tests pass.
- **Attestation (Phase 2, `docs/ATTESTATION.md`)**: a restricted P-256 AK
  under the same SRK (`tpmkey.CreateAK`), the EK certificate read from NV
  (`0x01C00002` RSA, `0x01C0000A` ECC) and checked against the EK the TPM
  re-derives from the TCG template, `TPM2_ActivateCredential` against the
  RA's privacy-CA challenge, and `TPM2_Certify` of the leaf under the AK with
  `SHA-256(keyAuthorization)` as `qualifyingData`, packed as the WebAuthn
  `tpm` statement (no `x5c`: the AK is registered). `identity.Manager` is the
  `enroll.Attester`.
- **Lifecycle (Phase 3)**: the ACME account is persisted, so `renew` needs
  no SSO; renewal is decided by the RA's ARI window (RFC 9773) or, without
  ARI, the last third of the validity; `revoke` via `revokeCert`; a systemd
  user timer runs `renew -if-needed` hourly.
- **CLI (`cmd/nailed`)**, static `CGO_ENABLED=0`: `status`,
  `generate-identity [-pin | -pin-prompt] [-force]`, `generate-csr <CN> [-o]`,
  `import-certificate`, `enroll`, `renew`, `revoke`, `enable-autorenew`,
  `disable-autorenew`, `export-certificate`, `delete-identity`, `version`.
- **PKCS#11 module (`bridge/` + `pkcs11/backend_linux.c` + `Makefile`)**:
  in-process Go-archive backend, builds `libnailed_pkcs11.so` (deps: libc +
  libcrypto only). The bridge's C API is unchanged by the attestation work.
- **Verified on real hardware** (`/dev/tpmrm0`, Phase 1): full lifecycle
  generate→CSR→CA-issue→import→status; PIN gating with `TPM_RC_AUTH_FAIL` + DA
  counter on wrong PIN; `p11tool --list-all` shows key/pubkey/cert and
  `p11tool --test-sign` passes all checks. The attestation path is verified
  against the software TPM; a run against a real TPM and a strict-mode RA is
  the cross-module end-to-end test.

## Enrollment and attestation flow

`nailed enroll -ra https://ra.corp.example [-tier tier1]`:

1. Preflight: an identity must exist (`generate-identity`); PIN login if the
   key is PIN-protected. An AK is created on first use (`ak.tss2.pem`).
2. **Device registration** (once per RA, `docs/ATTESTATION.md` §3): SSO in
   the browser → `POST /portal/devices/tpm/register` with the EK certificate
   and the AK public area → the RA answers a credential-activation challenge
   → `TPM2_ActivateCredential` (EK auth via `PolicySecret` on the
   endorsement hierarchy) recovers the secret → `.../activate` → the RA
   returns the `hardware_module` identifier, which must equal
   `attobj.TPMIdentifier(AK)` computed locally. Persisted as `device.json`.
3. **Certificate**: with a stored ACME account for this RA and tier the
   order runs on it (no SSO). Otherwise — or when the RA answers
   `accountDoesNotExist`/`unauthorized` — SSO → EAB → `newAccount`, and the
   new account is persisted (`acme-account.key` + `.json`).
4. The order carries the `hardware-module` identifier; the
   `device-attest-01` challenge is answered with `TPM2_Certify(leaf, AK,
   SHA-256(token "." thumbprint))` in a WebAuthn `tpm` attestation object,
   POSTed as a go-jose JWS (x/crypto/acme cannot send a payload). The RA
   verifies it against the registered AK. The CSR is signed by the TPM key;
   the issued chain lands in `cert.pem` + `chain.pem`.

SSO happens at most once per run and only when registration or a new account
needs it.

`nailed renew [-if-needed] [-before 72h]`: no SSO. Requires the persisted
account, device registration and certificate (else exit code 3 with a "run
nailed enroll" message). `-if-needed` asks the RA's `renewalInfo`
(`enroll.RenewalInfo`) and applies `enroll.NeedsRenewal`: due once the ARI
window has started, or — without ARI — when less than a third of the validity
remains; `-before D` additionally renews when less than `D` is left. Renewal
is a new order on the stored account with a fresh attestation.

`nailed revoke [-reason N]`: `revokeCert` signed by the stored account,
then removes `cert.pem`/`chain.pem`.

`nailed status` also reports validity and days left, the AK and its
hardware-module value, the device registration and the ACME account.

## Store layout (`$NAILED_HOME`, files 0600, directory 0700, atomic writes)

| File | Content | Lifetime |
|---|---|---|
| `key.tss2.pem` | leaf key blob (TSS2 PEM) | the identity |
| `cert.pem` / `chain.pem` | issued leaf / full chain | until renew, revoke or a new identity |
| `ak.tss2.pem` | attestation key blob | until a new identity or `delete-identity` |
| `device.json` | `hardware_module`, `device_id`, `ra_url`, `registered_at` | same as the AK |
| `acme-account.key` / `.json` | PKCS#8 account key / `url`, `directory`, `tier`, `created_at` | until `delete-identity` or the RA rejects it |

Record semantics (encoded as a stateful property test in `internal/store`):
`generate-identity -force` is a **new device** — it discards the certificate,
chain, AK and device registration (the RA identifies a device by its AK) but
**keeps the ACME account**, which belongs to the user; the next `enroll`
re-registers and issues without a new account (SSO is still needed for the
registration). `delete-identity` removes everything.

## Auto-renewal timer

`nailed enable-autorenew` writes `contrib/systemd/nailed-renew.service` and
`nailed-renew.timer` to `~/.config/systemd/user/` (or
`$XDG_CONFIG_HOME/systemd/user`), runs `systemctl --user daemon-reload` and
`enable --now nailed-renew.timer`. The timer is `OnCalendar=hourly`,
`RandomizedDelaySec=15m`, `Persistent=true`; the service runs
`%h/.local/bin/nailed renew -if-needed`, so install the binary there (or edit
`ExecStart`). No random instant inside the ARI window is persisted; the hourly
cadence plus the randomized delay spreads the load. A PIN-protected key needs
`NAILED_PIN` in the unit's environment (`systemctl --user edit`) or the timer
cannot attest. Exit code 3 from the service means the account or registration
is gone — run `nailed enroll` interactively. `nailed disable-autorenew` undoes
all of it; the manual steps are printed if `systemctl --user` is unavailable.

## Build & use

```
make all          # → build/nailed, build/libnailedtpm.a, build/libnailed_pkcs11.so
make test         # simulator-backed unit tests (CGO_ENABLED=1)
make install      # copy the .so to ~/.pkcs11_modules

# provision
./build/nailed generate-identity
./build/nailed enroll -ra https://ra.corp.example     # SSO once; registers the TPM, issues the cert
./build/nailed status
./build/nailed enable-autorenew                       # hourly renew -if-needed, no SSO

# manual CA path (no RA)
./build/nailed generate-csr "client-cn" -o req.csr
#   (sign req.csr with your CA → leaf.crt)
./build/nailed import-certificate leaf.crt

# use with openvpn
#   pkcs11-providers ~/.pkcs11_modules/libnailed_pkcs11.so
#   pkcs11-id '<from: openvpn --show-pkcs11-ids ...>'
```

Crypto: the shared module targets BoringSSL (`<openssl/mem.h>`); on Linux we
link system OpenSSL with a one-line shim (`pkcs11/compat/openssl/mem.h`), so the
C module compiles unmodified.

The Linux module is linked with `-Wl,-z,nodelete`: its embedded Go runtime
keeps background threads alive after `C_Finalize`, so the library must stay
mapped until process exit even when a client calls `dlclose`. Without this,
OpenVPN can crash after successfully listing certificates. `make test-pkcs11`
checks finalize, close, and reload without requiring a provisioned TPM.

Tests: `CGO_ENABLED=1 go test ./...` runs everything against the software TPM
(`go-tpm-tools/simulator`, test-only): AK attributes, NV-provisioned EK
certificates of both kinds, `credactivation.Generate` → `ActivateCredential`
round trips, a `Certify` property with a WebAuthn-style verifier and bit-flip
rejection, the store model, and `Manager.Attest` verified the way the RA will.
`tpmtest` (exported, test-only) provisions a simulator with a vendor-style EK
certificate so end-to-end tests can drive the registration against an RA.

## To-do / roadmap

- **Real-hardware attestation run**: `enroll` against a strict-mode RA with a
  vendor EK certificate (the software TPM has none); `x5c` in the `tpm`
  statement is not emitted (the registry path is used).
- **Token-info strings**: `../pkcs11/nailed_pkcs11.c` still reports
  `model=Apple T2/M1`, `token=Secure Enclave`. Set Linux/TPM values (a small
  edit or platform `#ifdef` in the shared module).
- **Object visibility**: `C_FindObjects` gates *all* objects on a certificate
  being present (inherited from macOS). Fine for OpenVPN; consider exposing the
  public/private key objects pre-cert.
- **Bus hardening**: the PIN is sent to the TPM as plaintext password auth.
  Optional salted/HMAC session to defend against a bus interposer.
- **Packaging**: strip (`-ldflags=-s -w`), arm64 builds/CI, optional reproducible
  BoringSSL build path instead of system OpenSSL; ship the systemd units.
- **Testing**: heavy test-only deps via `go-tpm-tools/simulator`
  (confidential-space, go-tdx-guest) — compile only for tests, absent from the
  shipped `.so`; could swap to an external `swtpm`. Add a build-tagged real-HW
  suite.

## Ships vs build-only

- **Ship**: `libnailed_pkcs11.so` (the module), `nailed` (the CLI),
  `contrib/systemd/*` (optional; `enable-autorenew` embeds them).
- **Build artifacts only** (regenerated by `make`, gitignore `build/`):
  `libnailedtpm.a`, `libnailedtpm.h`.
