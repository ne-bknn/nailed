<!-- Code generated from the svcconf key table; DO NOT EDIT. -->

# nailed-ra configuration reference

Precedence: flags > environment > YAML file > defaults.

| Key | Default | Environment | Flag | Description |
|---|---|---|---|---|
| `ari_explanation_url` | `` | `NAILED_RA_ARI_EXPLANATION_URL` | `--ari-explanation-url` | optional RFC 9773 explanationURL served with renewal information; deprecated env: RA_ARI_EXPLANATION_URL |
| `attest.ak_roots` | `` | `NAILED_RA_ATTEST_AK_ROOTS` | `--attest-ak-roots` | PEM bundle file or directory for optional tpm-statement x5c chains; deprecated env: RA_ATTEST_AK_ROOTS |
| `attest.apple_app_id` | `` | `NAILED_RA_ATTEST_APPLE_APP_ID` | `--attest-apple-app-id` | Apple App Attest app ID, <teamID>.<bundleID>; deprecated env: RA_ATTEST_APPLE_APP_ID |
| `attest.apple_development` | `false` | `NAILED_RA_ATTEST_APPLE_DEVELOPMENT` | `--attest-apple-development` | accept the appattestdevelop AAGUID; deprecated env: RA_ATTEST_APPLE_DEVELOPMENT |
| `attest.apple_root` | `` | `NAILED_RA_ATTEST_APPLE_ROOT` | `--attest-apple-root` | PEM file overriding the embedded Apple App Attest root; deprecated env: RA_ATTEST_APPLE_ROOT |
| `attest.mode` | `strict` | `NAILED_RA_ATTEST_MODE` | `--attest-mode` | strict\|stub (stub accepts unverified attestations; lab use only); deprecated env: RA_ATTESTATION, RA_ATTEST_MODE |
| `attest.tpm_roots` | `` | `NAILED_RA_ATTEST_TPM_ROOTS` | `--attest-tpm-roots` | PEM bundle file or directory of TPM vendor EK roots; deprecated env: RA_ATTEST_TPM_ROOTS |
| `crl.cache_path` | `/var/lib/nailed-ra/crl.der` | `NAILED_RA_CRL_CACHE_PATH` | `--crl-cache-path` | last-good DER CRL across restarts; empty disables disk caching; deprecated env: RA_CRL_CACHE_PATH; an explicit empty env value overrides the default |
| `crl.refresh` | `10m0s` | `NAILED_RA_CRL_REFRESH` | `--crl-refresh` | CA poll interval for the CRL; deprecated env: RA_CRL_REFRESH |
| `external_url` | `http://localhost:8080` | `NAILED_RA_EXTERNAL_URL` | `--external-url` | public base URL clients reach the RA at (no trailing slash); deprecated env: RA_EXTERNAL_URL |
| `listen` | `:8080` | `NAILED_RA_LISTEN` | `--listen` | HTTP listen address; deprecated env: RA_HTTP_ADDR, RA_LISTEN |
| `log_format` | `text` | `NAILED_RA_LOG_FORMAT` | `--log-format` | text\|json; deprecated env: RA_LOG_FORMAT |
| `log_level` | `info` | `NAILED_RA_LOG_LEVEL` | `--log-level` | debug\|info\|warn\|warning\|error; deprecated env: RA_LOG_LEVEL |
| `management.token` | `(secret)` | `NAILED_RA_MANAGEMENT_TOKEN` | — | RA service token for management identity API; deprecated env: RA_MANAGEMENT_TOKEN |
| `management.url` | `` | `NAILED_RA_MANAGEMENT_URL` | `--management-url` | central management HTTPS URL; empty disables integration; deprecated env: RA_MANAGEMENT_URL |
| `oidc.client_id` | `` | `NAILED_RA_OIDC_CLIENT_ID` | `--oidc-client-id` | OIDC client ID; deprecated env: RA_OIDC_CLIENT_ID |
| `oidc.issuer` | `` | `NAILED_RA_OIDC_ISSUER` | `--oidc-issuer` | OIDC issuer; empty disables the portal API; deprecated env: RA_OIDC_ISSUER |
| `openbao.addr` | `` | `NAILED_RA_OPENBAO_ADDR` | `--openbao-addr` | OpenBao address; empty disables the CA connection; deprecated env: RA_OPENBAO_ADDR |
| `openbao.mount` | `pki_int` | `NAILED_RA_OPENBAO_MOUNT` | `--openbao-mount` | mount path of the issuing CA engine; deprecated env: RA_OPENBAO_MOUNT |
| `openbao.role_id` | `` | `NAILED_RA_OPENBAO_ROLE_ID` | `--openbao-role-id` | AppRole role ID; deprecated env: RA_OPENBAO_ROLE_ID |
| `openbao.secret_id` | `(secret)` | `NAILED_RA_OPENBAO_SECRET_ID` | — | AppRole secret ID (env or config file only); deprecated env: RA_OPENBAO_SECRET_ID |
| `openbao.token` | `(secret)` | `NAILED_RA_OPENBAO_TOKEN` | — | pre-issued token, the dev-mode alternative to AppRole; deprecated env: RA_OPENBAO_TOKEN |
| `postgres_dsn` | `(secret)` | `NAILED_RA_POSTGRES_DSN` | — | Postgres DSN; empty disables Postgres; deprecated env: RA_POSTGRES_DSN |
