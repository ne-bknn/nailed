/* SPDX-License-Identifier: Apache-2.0
 *
 * Linux in-process backend for the nailed PKCS#11 module.
 *
 * This is the Linux counterpart of nailed_client.c. On macOS the module talks to
 * an entitled signing daemon over a Unix socket because the Secure Enclave is
 * only reachable from that process. On Linux the TPM is a device file with no
 * such gating, so there is no daemon: this file implements the same
 * nailed_client.h contract by calling directly into the Go TPM archive
 * (libnailedtpm), which drives /dev/tpmrm0 in-process. A PIN passed to
 * nailed_client_login is cached inside the Go archive for the host process's
 * lifetime.
 */

#include "nailed_client.h"
#include "libnailedtpm.h" /* Go exports: nailed_tpm_* */

#include <stdlib.h>
#include <string.h>

/* Result codes returned by the Go archive mirror nailed_result_t values. */
#define GO_KEYTYPE_USER_PRESENCE 1
#define GO_KEYTYPE_APP_PASSWORD  2

nailed_result_t nailed_client_init(nailed_client_t *client, const char *socket_path)
{
    if (!client) {
        return NAILED_ERROR_PROTOCOL;
    }
    memset(client, 0, sizeof(*client));
    client->socket_fd = -1;
    (void)socket_path; /* no socket in the in-process backend */
    return NAILED_OK;
}

void nailed_client_cleanup(nailed_client_t *client)
{
    if (!client) {
        return;
    }
    free(client->certificate_der);
    client->certificate_der = NULL;
    free(client->ec_point);
    client->ec_point = NULL;
}

nailed_result_t nailed_client_connect(nailed_client_t *client)
{
    (void)client; /* nothing to connect to */
    return NAILED_OK;
}

void nailed_client_disconnect(nailed_client_t *client)
{
    (void)client;
}

bool nailed_client_is_available(nailed_client_t *client)
{
    (void)client;
    return nailed_tpm_available() == 1;
}

nailed_result_t nailed_client_get_version(nailed_client_t *client, int *version)
{
    (void)client;
    if (!version) {
        return NAILED_ERROR_PROTOCOL;
    }
    *version = 1;
    return NAILED_OK;
}

nailed_result_t nailed_client_get_key_type(nailed_client_t *client,
                                           nailed_key_type_t *type_out)
{
    if (!type_out) {
        return NAILED_ERROR_PROTOCOL;
    }
    if (client && client->key_type_cached) {
        *type_out = client->key_type;
        return NAILED_OK;
    }

    int t = nailed_tpm_key_type();
    if (t < 0) {
        return NAILED_ERROR_NO_IDENTITY;
    }
    *type_out = (t == GO_KEYTYPE_APP_PASSWORD)
                    ? NAILED_KEY_TYPE_APPLICATION_PASSWORD
                    : NAILED_KEY_TYPE_USER_PRESENCE;
    if (client) {
        client->key_type = *type_out;
        client->key_type_cached = true;
    }
    return NAILED_OK;
}

nailed_result_t nailed_client_login(nailed_client_t *client,
                                    const uint8_t *pin, size_t pin_len)
{
    (void)client;
    if (!pin || pin_len == 0) {
        return NAILED_ERROR_PROTOCOL;
    }
    int r = nailed_tpm_login((unsigned char *)pin, (int)pin_len);
    return (r == 0) ? NAILED_OK : NAILED_ERROR_PIN_INCORRECT;
}

nailed_result_t nailed_client_get_certificate(nailed_client_t *client,
                                              uint8_t *cert_out,
                                              size_t *cert_len)
{
    if (!client || !cert_len) {
        return NAILED_ERROR_PROTOCOL;
    }

    if (!client->certificate_der) {
        uint8_t buf[NAILED_MAX_CERTIFICATE_SIZE];
        int n = nailed_tpm_certificate(buf, (int)sizeof(buf));
        if (n < 0) {
            return (n == NAILED_ERROR_NO_IDENTITY) ? NAILED_ERROR_NO_IDENTITY
                                                   : NAILED_ERROR_NO_CERTIFICATE;
        }
        client->certificate_der = malloc((size_t)n);
        if (!client->certificate_der) {
            return NAILED_ERROR_PROTOCOL;
        }
        memcpy(client->certificate_der, buf, (size_t)n);
        client->certificate_der_len = (size_t)n;
    }

    size_t need = client->certificate_der_len;
    if (!cert_out) { /* size query */
        *cert_len = need;
        return NAILED_OK;
    }
    if (*cert_len < need) {
        *cert_len = need;
        return NAILED_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(cert_out, client->certificate_der, need);
    *cert_len = need;
    return NAILED_OK;
}

/* Unlike macOS, the public key comes straight from the TPM key blob, so a public
 * key object is available even before a certificate is imported. */
nailed_result_t nailed_client_get_ec_point(nailed_client_t *client,
                                           uint8_t *ec_point_out,
                                           size_t *ec_point_len)
{
    if (!client || !ec_point_len) {
        return NAILED_ERROR_PROTOCOL;
    }

    if (!client->ec_point) {
        uint8_t buf[256];
        int n = nailed_tpm_pubkey(buf, (int)sizeof(buf));
        if (n < 0) {
            return NAILED_ERROR_NO_IDENTITY;
        }
        client->ec_point = malloc((size_t)n);
        if (!client->ec_point) {
            return NAILED_ERROR_PROTOCOL;
        }
        memcpy(client->ec_point, buf, (size_t)n);
        client->ec_point_len = (size_t)n;
    }

    size_t need = client->ec_point_len;
    if (!ec_point_out) {
        *ec_point_len = need;
        return NAILED_OK;
    }
    if (*ec_point_len < need) {
        *ec_point_len = need;
        return NAILED_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(ec_point_out, client->ec_point, need);
    *ec_point_len = need;
    return NAILED_OK;
}

nailed_result_t nailed_client_sign(nailed_client_t *client,
                                   const uint8_t *digest, size_t digest_len,
                                   uint8_t *signature_out, size_t *signature_len)
{
    (void)client;
    if (!digest || !signature_len) {
        return NAILED_ERROR_PROTOCOL;
    }
    if (digest_len != 32) {
        return NAILED_ERROR_PROTOCOL;
    }

    uint8_t sig[NAILED_MAX_SIGNATURE_SIZE];
    int n = nailed_tpm_sign((unsigned char *)digest, (int)digest_len,
                            sig, (int)sizeof(sig));
    if (n < 0) {
        return (n == NAILED_ERROR_PIN_INCORRECT) ? NAILED_ERROR_PIN_INCORRECT
                                                 : NAILED_ERROR_SIGNING_FAILED;
    }

    if (signature_out) {
        if (*signature_len < (size_t)n) {
            *signature_len = (size_t)n;
            return NAILED_ERROR_BUFFER_TOO_SMALL;
        }
        memcpy(signature_out, sig, (size_t)n);
    }
    *signature_len = (size_t)n;
    return NAILED_OK;
}
