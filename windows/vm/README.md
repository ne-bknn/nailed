# Windows test VM

A Windows 11 guest for running the Windows agent against a real (emulated)
TPM 2.0: the README's hardware checklist needs `ncrypt.dll` and the Platform
Crypto Provider, which have no simulator. The VM lives on a remote libvirt
host and is driven entirely from this directory over ssh.

| | |
|---|---|
| Host | `RedTower` (NixOS, libvirt 12, swtpm 0.10) — `VM_HOST` |
| Guest | `win11-nailed`: q35, 4 vCPU host-passthrough, 8 GB, 80 GB SATA qcow2, e1000e on the `br0` LAN bridge, fixed MAC `52:54:00:4e:a1:1d` |
| Firmware | OVMF with SMM, **Secure Boot enabled** (nixpkgs `OVMFFull` `OVMF_VARS.ms.fd`: Microsoft PK/KEK/db incl. the 2023 CAs) |
| TPM | `tpm-crb` backed by swtpm (`backend version 2.0`); state under `/var/lib/libvirt/swtpm/<uuid>/tpm2`, EK certificate issued by swtpm's local CA |
| Login | local admin `tester` / `nailed`, auto-logon; OpenSSH server with PowerShell as the login shell, your `~/.ssh/*.pub` keys authorized; RDP on |
| Files | ISOs and firmware in the `lab` pool, `/var/lib/libvirt/images/lab` (`Win11_25H2_English_x64_v2.iso`, `virtio-win.iso`, `OVMF_CODE.secboot.fd`, `OVMF_VARS.ms.fd`, `win11-nailed-unattend.iso`) |

The Windows 11 hardware checks are **not** bypassed: if Setup refuses to
install, the VM definition (UEFI / Secure Boot / TPM) is wrong, which is
exactly what the VM exists to exercise.

## Day-to-day

```
just vm deploy                 # cross-compile nailed.exe, scp to C:\nailed\bin (on PATH)
just vm run 'nailed status'    # any PowerShell command line in the guest
just vm smoke                  # the hardware checklist, phases 1-4, pass/fail per item
just vm ssh                    # interactive PowerShell
just vm push out/x.pem C:/nailed/out/x.pem
just vm pull C:/nailed/out/req.csr out/req.csr
just vm screenshot             # console -> out/*.png
just vm snapshot clean && just vm revert clean
just vm probe                  # pcpprobe/: what ncrypt/PCP really returns (properties, claim variants)
just vm console                # spice tunnel / RDP hints for the interactive checks
```

A snapshot named `clean` exists: provisioned, no identity, no AIK, nothing
under `C:\nailed\out`. `revert clean` is the quickest way back to a known
state between experiments.

`smoke` writes everything (every command's output, the throwaway CA, CSRs,
certificates, attestation blobs) to `out/smoke-<timestamp>/` and exits
non-zero if any check fails. Phase 4 (`attest-claim`) is checked too: the EK
certificate parses, the subject claim's nonce, certified name, key and AIK
signature all check out, the platform claim's quote, PCR digest and
signature likewise. The blobs from the first run are the fixtures in
`../internal/pcpclaim/testdata`.

What `smoke` cannot do: anything with a browser (the `enroll` SSO login, Edge
client auth) or OpenVPN. Use RDP for those (`vm console` prints the line).

## Creating / recreating the VM

```
just vm create        # unattend ISO from autounattend.xml + setup.ps1 + your ssh keys, virt-install, boot
just vm wait-ready    # ~20-30 min: Setup, OOBE, setup.ps1 (OpenSSH, qemu-ga, ...), reboot
just vm finalize      # detach the install media so boots stop asking for a key press
just vm snapshot clean
just vm nuke --yes    # destroy + undefine (nvram, TPM state, disk)
```

Prerequisites on the host, one-off (already done on RedTower): the Windows
ISO and `virtio-win.iso` in the pool, and the OVMF pair copied out of
`nix build nixpkgs#OVMFFull.fd` (`FV/OVMF_CODE.fd` → `OVMF_CODE.secboot.fd`,
`FV/OVMF_VARS.ms.fd`). Locally: `genisoimage`, `openssl`, ImageMagick for
screenshots, Go.

How the unattended install works: `autounattend.xml` (windowsPE: GPT layout,
Pro edition via the generic client key; specialize: hostname, RDP, copies
`nailed\` off the CD to `C:\nailed`; oobeSystem: local account, auto-logon,
no online-account screens, first logon runs `setup.ps1`). `setup.ps1`
installs the OpenSSH server capability (GitHub Win32-OpenSSH as fallback),
qemu-ga and virtio drivers from the virtio-win CD, disables sleep and
unattended update reboots, writes `C:\nailed\ready` and reboots. Its log is
`C:\nailed\setup.log`.

Environment knobs (all optional): `VM_HOST`, `VM_NAME`, `VM_USER`,
`VM_SSH_KEY`, `VM_PUBKEYS`, `VM_POOL_DIR`, `VM_BRIDGE`, `VM_MEMORY_MB`,
`VM_VCPUS`, `VM_DISK_GB`, `VM_MAC`, `WIN_ISO`, `OVMF_CODE`, `OVMF_VARS`.

## Notes

- Guest IP discovery: qemu-ga (`virsh domifaddr --source agent`), then the
  host's ARP table by MAC. The guest is on the LAN, not NAT; ssh goes through
  the host with `ProxyJump`, host keys of the guest are not pinned.
- The TPM is fresh per `create`: new EK, new EK certificate from the swtpm
  local CA (`swtpm-localca` on the host). The RA's trust store will need that
  CA for a strict end-to-end enrollment against this VM.
- `snapshot`/`revert` are libvirt internal snapshots taken while the VM
  runs (disk + RAM + NVRAM, revert verified: files written after the
  snapshot disappear, TPM ready and Secure Boot still on). They require the
  NVRAM in qcow2 format, which `create` sets up (`OVMF_VARS.ms.qcow2` as the
  template); `nvram-qcow2` converts a VM created before that, cold.
- `pcpprobe/` is a dependency-free Go program (own module, `//go:build
  windows`) that talks to ncrypt.dll directly. It established the provider
  behaviours listed in `../README.md` ("What the test VM corrected"); extend
  it when a cngstore call misbehaves rather than guessing from headers.
