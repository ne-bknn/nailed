# Real NCryptCreateClaim output

Captured on the Windows test VM (windows/vm: Windows 11 Pro 25H2 build
26200, Secure Boot on, swtpm TPM 2.0 rev 1.83) on 2026-09-08 with
`nailed attest-claim` and `vm.sh probe`. The AIK is the PCP-created
`nailed-aik` (RSA-2048, RSASSA/SHA-1), the identity key `nailed-identity`
(ECC P-256, signing only).

| File | Source | Nonce |
|---|---|---|
| `subject-claim.bin` | `attest-claim -type subject -nonce <subject-claim.nonce>` (NCRYPT_CLAIM_SUBJECT_ONLY) | `subject-claim.nonce` (hex, 32 bytes) |
| `authority-claim.bin` | `attest-claim -type authority` (NCRYPT_CLAIM_AUTHORITY_ONLY) | none |
| `identity-binding.bin` | the AIK's `PCP_TPM12_IDBINDING` property | — |
| `platform-claim.bin` | NCryptCreateClaim(NULL, hAIK, NCRYPT_CLAIM_PLATFORM), PCR mask 0xFFFF | bytes 0x00..0x1f |

The fixtures pin the layouts the parser implements; the tests verify the
signatures inside them against the AIK public key from the identity binding.
