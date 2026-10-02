/* SPDX-License-Identifier: Apache-2.0 */
#ifndef NAILED_TOKEN_INFO_H
#define NAILED_TOKEN_INFO_H

/* Select metadata from the compiler's target, including cross builds. */
#if defined(_WIN32)
#define NAILED_TOKEN_MODEL "windows"
#elif defined(__APPLE__)
#define NAILED_TOKEN_MODEL "apple"
#elif defined(__linux__)
#define NAILED_TOKEN_MODEL "linux"
#else
#error "Unsupported nailed token platform"
#endif

/* PKCS#11 text fields are space-padded by pad_string at the API boundary. */
#define NAILED_MANUFACTURER_ID "nailed"
#define NAILED_TOKEN_SERIAL "0000000000000001"

#if defined(__APPLE__)
#define NAILED_LIBRARY_DESC "Nailed Secure Enclave PKCS#11"
#define NAILED_SLOT_DESC "Nailed Secure Enclave Slot"
#define NAILED_TOKEN_LABEL "Secure Enclave"
#define NAILED_OBJECT_LABEL "SecureEnclave"
#else
#define NAILED_LIBRARY_DESC "Nailed TPM PKCS#11"
#define NAILED_SLOT_DESC "Nailed TPM Slot"
#define NAILED_TOKEN_LABEL "TPM"
#define NAILED_OBJECT_LABEL "TPM"
#endif

#endif /* NAILED_TOKEN_INFO_H */
