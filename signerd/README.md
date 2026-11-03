# Signer storage boundary

This directory is the first-step schema for the target signer, not a runnable
signing service. The service, mTLS authorization, CA provisioning and `vpnctl`
bootstrap are step 2 of the workspace implementation plan.

Use a dedicated PostgreSQL database and role. The schema owns issuers, scoped
idempotency requests, issuance results, revocations, CRL numbers and audit. CA
private keys stay in separately provisioned protected files; `key_reference` is
an identifier, never private key material. RA protocol state remains exclusively
in `nailed/ra/migrations`; control owns device/user/policy decisions.

Signing and a database transaction are not atomic. The service must reserve a
request/serial durably, reconcile pending requests after interruption, and commit
the issuance result before returning success. The schema alone does not implement
that recovery or provide a safe signing API.
