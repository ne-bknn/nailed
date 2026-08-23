# nailed — Linux (TPM 2.0)

The Linux backend of nailed: store a non-exportable private key in the TPM and
expose it via PKCS#11 for OpenVPN, browsers, and other consumers — with no
`tpm2-pkcs11`/`tpm2-tss` setup. The Linux analog of the macOS Secure Enclave
build.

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
nailed (CLI) ─────────────────────► identity/          facade (Generate/Sign/CSR/…)
                                     ├── internal/tpmkey   go-tpm + go-tpm-keyfiles
                                     └── internal/store    TSS2 PEM blob + cert (XDG)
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
- **CLI (`cmd/nailed`)**, static `CGO_ENABLED=0`: `status`,
  `generate-identity [-pin | -pin-prompt] [-force]`, `generate-csr <CN> [-o]`,
  `import-certificate`, `export-certificate`, `delete-identity`, `version`.
- **Self-service enrollment (`nailed enroll -ra <URL>`)** via the shared
  `../enroll` module: fetches the RA portal config, runs OIDC auth-code+PKCE
  in the browser (loopback redirect), exchanges the ID token for a single-use
  EAB, then ACME (`x/crypto/acme`) with a `hardware-module` order — the CSR is
  signed by the TPM key, the issued cert lands in the store. Attestation in
  the challenge is pending Phase 2 (the RA currently stubs it).
- **PKCS#11 module (`bridge/` + `pkcs11/backend_linux.c` + `Makefile`)**:
  in-process Go-archive backend, builds `libnailed_pkcs11.so` (deps: libc +
  libcrypto only).
- **Verified on real hardware** (`/dev/tpmrm0`): full lifecycle
  generate→CSR→CA-issue→import→status; PIN gating with `TPM_RC_AUTH_FAIL` + DA
  counter on wrong PIN; `p11tool --list-all` shows key/pubkey/cert and
  `p11tool --test-sign` passes all checks.

## Build & use

```
make all          # → build/nailed, build/libnailed_pkcs11.a, build/libnailed_pkcs11.so
make test         # simulator-backed unit tests (CGO_ENABLED=1)
make install      # copy the .so to ~/.pkcs11_modules

# provision
./build/nailed generate-identity
./build/nailed generate-csr "client-cn" -o req.csr
#   (sign req.csr with your CA → leaf.crt)
./build/nailed import-certificate leaf.crt
./build/nailed status

# use with openvpn
#   pkcs11-providers ~/.pkcs11_modules/libnailed_pkcs11.so
#   pkcs11-id '<from: openvpn --show-pkcs11-ids ...>'
```

Crypto: the shared module targets BoringSSL (`<openssl/mem.h>`); on Linux we
link system OpenSSL with a one-line shim (`pkcs11/compat/openssl/mem.h`), so the
C module compiles unmodified.

## To-do / roadmap

- **Phase 4 — attestation** (not started): AK provisioning + `TPM2_Certify`,
  `nailed attest`, bundle with EK cert chain via `go-attestation`. This is the
  real key attestation macOS couldn't do.
- **Token-info strings**: `../pkcs11/nailed_pkcs11.c` still reports
  `model=Apple T2/M1`, `token=Secure Enclave`. Set Linux/TPM values (a small
  edit or platform `#ifdef` in the shared module).
- **Object visibility**: `C_FindObjects` gates *all* objects on a certificate
  being present (inherited from macOS). Fine for OpenVPN; consider exposing the
  public/private key objects pre-cert.
- **Bus hardening**: the PIN is sent to the TPM as plaintext password auth.
  Optional salted/HMAC session to defend against a bus interposer.
- **Autostart**: a systemd user unit (the `enable-login-item` analog) — only
  relevant if we add a background/status component; the module itself needs none.
- **Packaging**: strip (`-ldflags=-s -w`), arm64 builds/CI, optional reproducible
  BoringSSL build path instead of system OpenSSL.
- **Testing**: heavy test-only deps via `go-tpm-tools/simulator`
  (confidential-space, go-tdx-guest) — compile only for tests, absent from the
  shipped `.so`; could swap to an external `swtpm`. Add a build-tagged real-HW
  suite.

## Ships vs build-only

- **Ship**: `libnailed_pkcs11.so` (the module), `nailed` (the CLI).
- **Build artifacts only** (regenerated by `make`, gitignore `build/`):
  `libnailedtpm.a`, `libnailedtpm.h`.
