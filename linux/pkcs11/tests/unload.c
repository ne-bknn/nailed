/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "nailed_pkcs11_platform.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    /* Do not read or modify the user's identity; no TPM provisioning needed. */
    char store[] = "/tmp/nailed-unload-XXXXXX";
    CHECK(mkdtemp(store) != NULL);
    CHECK(setenv("NAILED_HOME", store, 1) == 0);

    for (int i = 0; i < 3; i++) {
        void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        if (!module) {
            fprintf(stderr, "%s\n", dlerror());
            return EXIT_FAILURE;
        }
        CK_C_GetFunctionList get_functions =
            (CK_C_GetFunctionList)dlsym(module, "C_GetFunctionList");
        CHECK(get_functions != NULL);
        CK_FUNCTION_LIST_PTR functions = NULL;
        CHECK(get_functions(&functions) == CKR_OK);
        CHECK(functions->C_Initialize(NULL) == CKR_OK);
        /* Enter Go so its runtime is running before the library is closed. */
        CK_SLOT_INFO info;
        CHECK(functions->C_GetSlotInfo(0, &info) == CKR_OK);
        CHECK(functions->C_Finalize(NULL) == CKR_OK);
        CHECK(dlclose(module) == 0);

        /* Background threads must still have mapped code after dlclose. */
        void *resident = dlopen(argv[1], RTLD_NOW | RTLD_NOLOAD);
        CHECK(resident != NULL);
        CHECK(dlclose(resident) == 0);
        struct timespec delay = { .tv_nsec = 100000000 };
        nanosleep(&delay, NULL);
    }
    CHECK(rmdir(store) == 0);
    puts("PKCS#11 finalize, dlclose, and reload passed");
    return EXIT_SUCCESS;
}
