# nailed

Use Secure Enclave on M* Macs as a generic PKCS#11 secure token.

<img width="2358" height="696" alt="connection" src="https://github.com/user-attachments/assets/f80e0455-c228-4596-9d49-86f4ba3340b4" />


## Motivation

TL;DR: The main goal of this project is to make it possible to run OpenVPN with keys stored inside Secure Enclave. But it works as a generic PKCS#11 interface.

You can run OpenVPN on Linux with unextractable key material on TPM using [tpm-pkcs11](https://github.com/tpm2-software/tpm2-pkcs11) or [tpm2-openssl provider](https://github.com/tpm2-software/tpm2-openssl). You can run OpenVPN on Windows with key material on TPM by just using appropriate [Crypto Provider](https://en.wikipedia.org/wiki/Cryptographic_Service_Provider). What about modern Macs, those with Secure Enclave chips? Secure Enclave does not have standard interfaces (well, it [does](https://gist.github.com/arianvp/5f59f1783e3eaf1a2d4cd8e952bb4acf), but it does not solve my problem). You cannot run OpenVPN with keys inside Secure Enclave. 

## How to use

You can find built, signed and notarized binaries in `Releases` of this repo (or you can build everything yourself).

GUI was removed in 1.3.0. You get a menu bar item with basic info and a CLI:

```
nailed --help
nailed v1.3.0 — Secure Enclave identity manager

Usage: nailed <command> [options]

Commands:
  status                          Show identity and certificate status
  generate-identity               Generate a new Secure Enclave key pair
  generate-csr <CN> [-o FILE]     Generate a Certificate Signing Request
  import-certificate <FILE>       Import a signed certificate (PEM or DER)
  export-certificate [-o FILE]    Export the certificate in PEM format
  delete-identity [--force]       Delete the identity (irreversible)
  enable-login-item               Register nailed to launch at login
  disable-login-item              Remove nailed from login items

Run 'nailed <command> --help' for details on a specific command.

When invoked without a command, the menu bar service starts (signing server + status icon).
```

You can generate a key and a CSR via CLI, sign the CSR with your CA, import the certificate back. `nailed enable-login-item` makes the service auto-start on boot.

The PKCS#11 module is installed in `~/.pkcs11_modules` - you can use it with `OpenVPN Connect` right away.

To run `openvpn` from the terminal/Tunnelblick, find the PKCS#11 ID with `openvpn --show-pkcs11-ids ~/.pkcs11_modules/libnailed_pkcs11.dylib` and use the following snippet in your config:

```
pkcs11-id <serialized id>
pkcs11-providers ~/.pkcs11_modules/libnailed_pkcs11.dylib
```

The PKCS#11 model is selected automatically from the build target (`apple`,
`linux`, or `windows`). Apple uses the `Secure Enclave` token label; TPM
platforms use `TPM`. Serialized IDs therefore look like:

```text
nailed/apple/0000000000000001/Secure\x20Enclave/536563757265456E636C617665
nailed/linux/0000000000000001/TPM/54504D
```

After upgrading from the old hardcoded Apple metadata, rerun
`openvpn --show-pkcs11-ids <module>` and update `pkcs11-id` in your config.
The metadata definitions live in `pkcs11/nailed_token_info.h`. Windows has
metadata reserved for a future module; the current Windows client uses CNG
with `cryptoapicert`, so it does not emit a PKCS#11 serialized ID.

Currently the default Tunnelblick openvpn binary does not support PKCS#11; see below.


## Current OpenVPN client situation

OpenVPN Connect has PKCS#11 support out of the box, but has a bug where it asks for PKCS#11 PIN even when the module does not require a PIN (`CKF_PROTECTED_AUTHENTICATION_PATH` in case of nailed). That's quite a letdown on the UX side.  
Tunnelblick ships openvpn binaries without PKCS#11 support for some reason.  
So, now openvpn binaries with PKCS#11 support are built and released together with nailed to simplify nailed+Tunnelblick deployments. The binary is put in the directory where Tunnelblick expects it by the package. Homebrew-provided binary works just as well though - you don't need this specially-crafted one. 

## How it works

This solution started as an OpenVPN management server, but evolved into a PKCS#11 module (that OpenVPN can use). Currently, the PKCS#11 shared library communicates with a signing server over a Unix socket using the OpenVPN management protocol. 

## Roadmap

1) ~~Switch from "OpenVPN Management Protocol over Unix Socket" to "Background Service available over XPC"~~ - does not work for nailed.
2) ~~Introduce App Attestation with configurable backend.~~ App Attest keys cannot sign arbitrary data, so they cannot *be* the PKCS#11 key. They can still attest the app, and the app can then assert which Secure Enclave key it generated: that is the model the enrollment system below uses (`docs/ATTESTATION.md` §1.2).
3) **Self-service enrollment (in progress).** nailed is growing from a key holder into an enrollment agent: SSO login, an ACME registration authority with the `device-attest-01` challenge, hardware key attestation (TPM 2.0 on Linux/Windows, App Attest on macOS), and certificate lifecycle (renewal, revocation, CRL). The plan is `ra/PLAN.md`; the wire contract is `docs/ATTESTATION.md`; the Linux and Windows agents live in `linux/` and `windows/`, the RA in `ra/`, the shared client in `enroll/`. The macOS app will gain the same `enroll`/`renew` commands.

## Repository layout

| Path | What |
|---|---|
| `nailed/`, `pkcs11/`, `openvpn-build/` | the macOS app, the shared PKCS#11 C module, the OpenVPN build |
| `linux/` | Linux TPM 2.0 agent + in-process PKCS#11 module |
| `windows/` | Windows TPM 2.0 provisioning tool (CNG, no PKCS#11) |
| `enroll/` | shared enrollment client: OIDC PKCE login, EAB, ACME, attestation codec (`attobj`) |
| `ra/` | the registration authority (ACME server + attestation + lifecycle); generated startup configuration reference in `ra/docs/config.md` |
| `docs/` | the attestation and lifecycle wire contract |

From `ra/`, run `go run ./cmd/configdoc` after changing the RA configuration
key table; its drift test checks the example and reference.

Development: `just check` (format, lint, tidy, short tests), `just test-podman <module>` for the container-backed integration tests. CI: `.gitlab-ci.yml` (internal) and `.github/workflows/` (public).

## Shared VM packaging

[nailed-ra packaging](../ci/README.md) uses the shared VPN CI project.
`.release.json` generates the GoReleaser configuration and Debian lifecycle
scripts; regenerate with `python3 ../ci/scripts/release_config.py .`.
Packages contain a static binary, systemd unit and a default Debian conffile
at `/etc/nailed-ra/config.yaml` (mode `0640`, `root:nailed-ra`). Fresh installs stay
stopped until configured; upgrades retain service enablement and use dpkg's
conffile handling. Protected version tags publish verified packages.
Local build helpers need sibling `ci`, GoReleaser and Python with PyYAML.
The `version` command reports the common version, full commit and timestamp.

Use `just build-ra` for `bin/nailed-ra` or `just release-ra-snapshot` for
`dist/nailed-ra_*.deb`. The Ansible RA role installs this package.

## VPN management integration

The RA can use central device identities and publish certificate state. See
[RA management integration](ra/docs/MANAGEMENT.md) for configuration and rollout.
