/* Build-time compat shim: BoringSSL exposes OPENSSL_free/OPENSSL_malloc via
 * <openssl/mem.h>; OpenSSL provides them via <openssl/crypto.h>. Lets the
 * shared, BoringSSL-targeting nailed_pkcs11.c compile unmodified against
 * system OpenSSL on Linux. */
#ifndef NAILED_COMPAT_OPENSSL_MEM_H
#define NAILED_COMPAT_OPENSSL_MEM_H
#include <openssl/crypto.h>
#endif
