# Signer and PKI provisioning

Step 2 implements a runnable signer, its PostgreSQL ledger, one-host bootstrap,
restricted service renewal, and shared management-domain mTLS. It does not switch
the running MVP automatically. The completed target runtimes and Ansible installation
are described in the [deployment guide](../../deploy/README.md).

## Trust and ownership

One signer process holds two online issuing keys: VPN and management. Separate
roots stay in an operator-controlled offline directory. PostgreSQL contains no
private keys. The signer alone opens its database and owns its migrations; control
and RA use APIs. Production database connections require `sslmode=verify-full`.

`vpnctl` invokes the installed `/usr/bin/signerd` executable as its local PKI
backend, without a shell. This keeps database access and profile implementation
inside the signer module. Bootstrap, provisioning, revocation and offline CA
operations require root. There is no remote bootstrap/admin endpoint. An absolute
`VPNCTL_SIGNER_BINARY` override supports local builds. Human `vpnctl login` and
`admin provision` are step 4; existing MVP login commands are not target-service
authentication.

Identities use one canonical URI SAN:

- `spiffe://<installation>/service/control/<instance>`
- `spiffe://<installation>/service/ra/<instance>`
- `spiffe://<installation>/service/signer/<instance>`
- `spiffe://<installation>/service/openvpn/<instance>` (management CRL reader)
- `spiffe://<installation>/service/admission/<instance>/gateway/<gateway>`
- `spiffe://<installation>/service/firewall/<instance>/gateway/<gateway>`

Components are lowercase letters/digits/hyphens, at most 63 characters. This is a
URI naming convention, not a dependency on a SPIFFE runtime. Instance authorization
is explicit local service configuration. VPN certificates cannot authenticate to
management APIs. No CN identity fallback, bearer fallback, or RA direct issuance.

## One-host bootstrap

Install PostgreSQL, a signer-owned database/role with verified TLS, `signerd`, and
`vpnctl`. Database administration and service users/directories remain host/Ansible
responsibilities. The examples assume the operator has populated `VPN_SIGNER_DSN`
through a protected environment file; do not put credentials on command lines.

Run as root on the signer host:

```sh
vpnctl bootstrap init \
  --directory /var/lib/signerd/pki \
  --offline-directory /mnt/offline-vpn-roots \
  --installation vpn \
  --signer-hosts localhost,127.0.0.1 \
  --gateways gateway-a
```

The input plan is immutable. Repeating it verifies/reuses existing keys, CSRs,
issuer bindings and issuance results. Different installation parameters or trust
material are rejected. Provisioning writes keys and fixed CSRs durably, commits
leaf issuance before publishing certificates, and resumes interrupted publication.
No MVP data or credentials are imported.

Bootstrap creates service directories for signer, control, RA, the OpenVPN CRL
reader, admission/firewall per gateway, and the VPN server. Only signer/control/RA
receive server SANs from `--signer-hosts`; other management credentials are client
only. Ansible must install each service's own credential and public trust/CRL files
under that service's account, never distribute the online CA private keys. Change
the online signer's directory ownership to `signerd:signerd` before starting its
unit. Offline root ownership remains with the operator. Unmount offline roots after
bootstrap; normal operation and completed-bootstrap retries do not read root keys.

The generated online layout is:

```text
bootstrap.json                 immutable installation plan
bootstrap.complete             completed initial provisioning
vpn/{root.pem,root.crl,issuer.pem,issuer.crl,key.pem}
management/{root.pem,root.crl,issuer.pem,issuer.crl,key.pem}
services/<service>/{key.pem,request.der,certificate.pem}
services/<service>/renewals/<request-id>/...
services/<service>/current     atomic active-renewal generation pointer
```

Provisioned keys and directories use owner-only permissions. Services load a
matching certificate/key generation through `ServiceCertificate`; loading the
original `key.pem` directly after renewal would ignore the current generation.
Consumers need their own writable cache containing both domains' public
`root.pem`, `issuer.pem`, `root.crl`, and `issuer.crl`, not the signer keys.

## Run and operate

`contrib/config.example.json` is strict JSON, installed at
`/etc/signerd/config.yaml` by the shared package convention. It declares the listener,
public URL, DSN environment variable, exact control identities, and lifetime limits.
The systemd unit reads `/etc/signerd/database.env`; keep that file protected.

```sh
signerd run --config /etc/signerd/config.yaml
```

Bind the management listener to loopback or a management interface. Do not expose
it through employee/public ingress. The separate operator listener accepts only a
loopback IP and exposes `/healthz`, `/readyz`, and `/metrics`.

Default lifetimes: roots 10 years, issuing CAs 3 years, management leaves 7 days,
VPN clients 24 hours, VPN servers 30 days, issuing CRLs 24 hours, root CRLs 365 days.
Runtime leaf/issuing-CRL limits are configurable. Automatic renewal retains the
original requested leaf lifetime and is still subject to current limits; reducing
limits below an existing credential's request requires explicit reprovisioning.
The signer renews its own TLS credential through mTLS after half its lifetime and
reloads it without restarting. Other services use `RenewService` or the CLI during
their runtime integration in steps 3–4.

```sh
vpnctl pki provision --directory /var/lib/signerd/pki \
  --out /root/new-firewall --request-id firewall-gateway-b-1 \
  --identity spiffe://vpn/service/firewall/primary/gateway/gateway-b

vpnctl pki renew --url https://localhost:9444 \
  --signer-identity spiffe://vpn/service/signer/primary \
  --directory /var/lib/my-service/trust \
  --service-directory /var/lib/my-service/credential \
  --request-id renewal-001

vpnctl pki revoke --directory /var/lib/signerd/pki \
  --request-id revoke-001 --fingerprint <sha256-der> --reason 1
```

Use a new output directory/request ID for operator reprovisioning. Do not overwrite
an active key/certificate pair. `pki key --key <path>` and `pki csr --key <path>
--out <request.der>` generate a destination-held key and CSR; `pki provision --csr
<request.der>` signs that CSR and writes only its public certificate chain to the
output directory. Renewal authenticates the still-valid, non-revoked current
credential and verifies possession of the new key. Identity, scope, SANs, usages
and profile cannot change. Expired/revoked services require operator reprovisioning.
VPN client renewal authorization is separate and remains step 4.

## APIs and authorization

All routes use management-domain mTLS, TLS 1.3 minimum, server DNS/IP verification,
and an exact expected signer URI. JSON requests reject unknown fields, extra values,
and bodies over 64 KiB. Errors are 400 invalid, 403 unauthorized, 404 absent, 409
idempotency conflict, and 503 unavailable. Internal/database details are not returned.

| Method/path | Authorized caller |
| --- | --- |
| `POST /api/v1/certificates` | Configured control identities; VPN client profile only |
| `GET /api/v1/requests/{id}` | Original caller identity only |
| `POST /api/v1/revocations` | Configured control identities; VPN clients only |
| `POST /api/v1/renew` | A recorded service credential renewing its own authority |
| `GET /api/v1/issuers/{vpn\|management}` | Authenticated management services |
| `GET /api/v1/crls/{vpn\|management\|vpn-root\|management-root}` | Management services; signed-CRL recovery exception below |

Request structures and Go clients live in `svcservice/signerclient`;
`protocol.go` retains signer-facing aliases. Control/gateway method authorization
is in management's `serviceauth` package, and `control/httpapi` installs it on the
step-3 target listener. Issuance never calls control back for a
permit. Control remains responsible for device authorization and ban races.

## Durability and revocation

Issuance reserves caller/request ID, canonical input digest, serial, profile version,
and fixed validity timestamps in PostgreSQL before signing. A second transaction
serializes signing and commits the exact certificate plus audit before returning it.
Identical retries return the stored certificate; changed requests conflict. Signing
may repeat after an unpublished attempt, but there is one committed result. The
15-second worker resumes pending requests; expired/revoked renewal authorizations
become terminal failures. Keys are never read from the database.

Revocation commits independently from CRL publication. The API reports both
`revoked_at` and `crl_published`; a publication failure leaves a durable pending
revocation, detected by the worker after restart. CRL generation serializes with
revocation under the issuer lock and commits numbers/bytes together. Lists refresh
before expiry even without new revocations. Local consumers converge on the new
management CRL on the maintenance cycle (15 seconds); renewal additionally checks
its authorizing certificate's revocation in the ledger under the issuance lock.

Ordinary mTLS calls require current signed CRLs for the leaf and intermediate;
expiry blocks operations. Per-request peer checks also cover retained connections.
Only the four CRL read routes bypass CRL freshness/revocation enforcement; they
still require a valid management certificate chain. Recovery clients verify server
chain, hostname and exact identity, and can access only these fixed read routes.
Signed lists are verified for issuer, freshness, number rollback and equivocation
before atomic durable installation. A failed download does not clear retained state.
This exception does not allow issuance, renewal, or other API operations. Expired
TLS certificates still require operator recovery.

Refresh a service's cache with `vpnctl pki crl-refresh` using the same URL, identity,
trust directory and service-directory flags as renewal. The step-3 `vpn-crl-publisher` maintains a PEM bundle for OpenVPN using a separate
reader identity. Real OpenVPN tests cover revocation, certificate/CRL expiry and
refreshed CRLs; see the [gateway guide](../../management-server/docs/gateway-runtime.md).

Root CRLs require explicit offline maintenance before their yearly expiry:

```sh
vpnctl pki root-crl --root-directory /mnt/offline-vpn-roots/management \
  --out /var/lib/signerd/pki/management/root.crl
```

Add `--revoke-serial <decimal-issuer-serial> --reason 2` for permanent issuer
revocation. Existing entries are retained. A revoked/expired issuer cannot sign.
A stopped signer with an expired root CRL needs the operator to install the refreshed
root CRL before startup. This is not automatic root-key access.

For externally signed intermediates, use `pki ca-sign --root-directory ... --csr
... --name ... --out ...` offline, then `pki ca-import --directory ... --domain
vpn|management --root-certificate ... --issuer-certificate ... --key ... --root-crl
...` before bootstrap. Import validates the chain, key, CA constraints and root CRL
and refuses replacing existing material. Do not import MVP trust domains.

Alert on `vpn_signer_authority_available == 0`, growing
`vpn_signer_pending_requests`, approaching `vpn_signer_crl_next_update_seconds`,
and `vpn_signer_service_certificate_not_after_seconds`. Root CRL deadlines also need
operator scheduling; the signer's readiness fails when issuer trust is unavailable.

## Verification and build

```sh
go test -short ./...           # tests that do not need containers
go test -race ./...            # full suite; requires a working Docker daemon
```

All PostgreSQL tests use Testcontainers. Each test provisions an isolated server,
generates its own CA/server certificate for the Docker host, waits for readiness,
and registers automatic cleanup. Database connections use `sslmode=verify-full`,
including the full daemon/renewal test. No externally supplied database DSNs or
manually started PostgreSQL containers are required. The explicit insecure database
option remains unavailable in the daemon and provisioning CLI.

Use `NAILED_TEST_POSTGRES_IMAGE` to override the default `postgres:18-alpine` image.
Testcontainers honors its standard Docker endpoint and registry settings. Outside
`-short` mode, an unavailable Docker daemon fails the integration tests rather
than silently skipping them. Tests cover concurrent retries, every issuance commit
boundary, CRL crash recovery, restart,
bootstrap interruption, root revocation, real mTLS authorization, renewal, and
expired authorization. Shared `svcservice/mtls` tests cover CRL rollback/expiry and
retained-connection certificate expiry.

`go build ./cmd/signerd` builds the daemon/provisioning backend. Package metadata
and generated GoReleaser files are module-local. From the workspace root:

```sh
python3 ci/scripts/release_config.py --check nailed/signerd
cd nailed/signerd
goreleaser release --snapshot --clean --skip=publish
```

CI includes signer format/lint/vet/build tests, a Testcontainers integration job,
and separate signer package artifacts. CI supplies only the Docker daemon;
PostgreSQL startup, TLS provisioning and cleanup belong to the test harness. No
signer publishing or deployment job is enabled.
Publish the updated shared library as `svcservice v0.1.4` before running consumer
pipelines: local sibling replacements work now, while CI resolves pinned tags.
