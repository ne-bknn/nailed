# nailed — Windows (TPM 2.0)

The Windows backend of nailed: provision a non-exportable private key in the TPM
and a linked certificate in the user's store, so native consumers pick it up for
client auth — **without a PKCS#11 module**.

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
nailed.exe (CLI, pure Go, no cgo, GOOS=windows)
   └── internal/cngstore   NCrypt over Platform Crypto Provider (TPM)
          NCryptCreatePersistedKey / NCryptSignHash / NCryptExportKey / …
                 │
              TPM 2.0
   (Phase 2) → crypt32: CurrentUser\My + CERT_KEY_PROV_INFO link
```

Module: `github.com/ne-bknn/nailed/windows`. Decisions: **CurrentUser** store
(no admin/UAC), **PIN dropped** (silent operation; TPM non-exportability is the
boundary), **P-256/ECDSA**, single identity (container `nailed-identity`),
hand-rolled NCrypt over `x/sys/windows` (only dependency), syscall patterns
transcribed from `google/certtostore`. **No Authenticode** (cost) — fine, since
nothing here requires a signed binary; only cosmetic SmartScreen/MOTW friction
for downloaded exes.

## Status — done (⚠️ not yet tested on hardware)

- **`internal/cngstore`**: `Generate` (non-exportable P-256, signing-only,
  optional overwrite), `Exists`, `HardwareBacked` (confirms TPM vs software via
  `NCRYPT_IMPL_TYPE`), `PublicKey` (parses `BCRYPT_ECCKEY_BLOB`), `Delete`,
  `Signer` (`crypto.Signer`; `NCryptSignHash` raw R‖S → DER).
- **CLI (`cmd/nailed`)**: `status`, `generate-identity [-force]`,
  `generate-csr <CN> [-o]`, `delete-identity`, `version`.
- **Cross-compiles** to a 3.3 MB pure-Go `nailed.exe` (PE32+ x86-64) from Linux;
  vet- and gofmt-clean.

## Build & test

```
cd windows
go build -ldflags="-s -w" -o nailed.exe ./cmd/nailed     # or GOOS=windows from Linux
```

Run on a Windows 10/11 box with TPM 2.0 and report output:

```
nailed status                        # expect: Identity none
nailed generate-identity             # creates the TPM key
nailed status                        # expect: present, TPM-backed: yes (hardware), public key
nailed generate-csr test -o req.csr  # signs a CSR via the TPM
nailed delete-identity
#   openssl req -in req.csr -noout -verify   # confirms the TPM-signed CSR
```

## To-do / roadmap

- **Phase 1 verify (blocking, needs hardware)**: confirm `HardwareBacked` is
  `true` (genuine TPM, not software KSP fallback) and that the `NCryptSignHash`
  R‖S → DER conversion verifies. Errors surface the NCrypt `NTE_*` status.
- **Phase 2 — cert store**: `import-certificate` →
  `CertOpenStore(CurrentUser\My)` + `CertAddCertificateContextToStore` +
  `CertSetCertificateContextProperty(CERT_KEY_PROV_INFO)` linking to the
  container; `export-certificate`; `status` enumerates the store and prints the
  **SHA-1 thumbprint** (for OpenVPN `cryptoapicert`); `delete` removes cert too.
  Introduce a small `identity` facade mirroring Linux.
- **Phase 3 — consumer wiring**: docs/snippets for OpenVPN (`cryptoapicert
  "THUMB:…"`), EAP-TLS WLAN profile, Edge/Chrome (automatic), Firefox
  (`osclientcerts` pref). Add **Client Auth EKU** (1.3.6.1.5.5.7.3.2) to the CSR
  (Phase 1 omits it; CAs usually set it).
- **Phase 4 — attestation**: `NCryptCreateClaim` TPM key-attestation statement;
  `nailed attest` (hand-rolled NCrypt — certtostore never covered this).
- **Optional later**: `LocalMachine` store via `-machine` (needs admin/UAC) for
  machine-level WiFi; a status tray app (macOS menu-bar analog).

## Testing note

There is no CNG software simulator equivalent, so correctness is verified on real
hardware. A software-KSP test path (`Microsoft Software Key Storage Provider`)
could exercise the non-TPM logic in CI.
