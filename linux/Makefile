# SPDX-License-Identifier: Apache-2.0
#
# Builds the Linux nailed artifacts:
#   - nailed                 the static management CLI (CGO_ENABLED=0)
#   - libnailedtpm.a         the Go TPM backend as a C archive (c-archive)
#   - libnailed_pkcs11.so    the PKCS#11 module: the shared C module from
#                            ../pkcs11 + the in-process backend, linked against
#                            the Go archive. No socket, no daemon.
#
# Crypto: the shared module targets BoringSSL (it includes <openssl/mem.h>). On
# Linux we link system OpenSSL instead, with a one-line compat shim in
# pkcs11/compat/openssl/mem.h, so the C module compiles unmodified. To use the
# vendored BoringSSL instead, build ../pkcs11/vendor/boringssl and point
# OPENSSL_CFLAGS/OPENSSL_LIBS at it.

GO ?= go
CC ?= cc

PKCS11 := ../pkcs11
BUILD  := build

ARCHIVE := $(BUILD)/libnailedtpm.a
HEADER  := $(BUILD)/libnailedtpm.h
SO      := $(BUILD)/libnailed_pkcs11.so
CLI     := $(BUILD)/nailed

CFLAGS   := -Wall -Wextra -fPIC -O2 -std=c11
INCLUDES := -Ipkcs11/compat -I$(PKCS11) -I$(PKCS11)/vendor/pkcs11 -I$(BUILD)
OPENSSL_CFLAGS := $(shell pkg-config --cflags libcrypto)
OPENSSL_LIBS   := $(shell pkg-config --libs libcrypto)

GO_SRCS := $(shell find . -name '*.go' -not -path './$(BUILD)/*')

.PHONY: all cli so test test-pkcs11 clean install
all: cli so

# --- Go artifacts ---
cli: $(CLI)
$(CLI): $(GO_SRCS)
	mkdir -p $(BUILD)
	CGO_ENABLED=0 $(GO) build -o $(CLI) ./cmd/nailed

$(ARCHIVE) $(HEADER): $(GO_SRCS)
	mkdir -p $(BUILD)
	CGO_ENABLED=1 $(GO) build -buildmode=c-archive -o $(ARCHIVE) ./bridge

# --- PKCS#11 shared object ---
so: $(SO)

$(BUILD)/nailed_pkcs11.o: $(PKCS11)/nailed_pkcs11.c $(PKCS11)/nailed_token_info.h $(HEADER)
	$(CC) $(CFLAGS) $(INCLUDES) $(OPENSSL_CFLAGS) -c -o $@ $<

$(BUILD)/backend_linux.o: pkcs11/backend_linux.c $(HEADER)
	$(CC) $(CFLAGS) $(INCLUDES) $(OPENSSL_CFLAGS) -c -o $@ $<

# Go runtime threads survive C_Finalize. Keep their code mapped after dlclose
# (for example, when OpenVPN finishes --show-pkcs11-ids).
$(SO): $(BUILD)/nailed_pkcs11.o $(BUILD)/backend_linux.o $(ARCHIVE) Makefile
	$(CC) -shared -Wl,-z,nodelete -o $@ $(BUILD)/nailed_pkcs11.o $(BUILD)/backend_linux.o \
		$(ARCHIVE) $(OPENSSL_LIBS) -lpthread -ldl

# --- misc ---
test: test-pkcs11
	CGO_ENABLED=1 $(GO) test ./...

$(BUILD)/test-pkcs11-unload: pkcs11/tests/unload.c $(PKCS11)/nailed_pkcs11_platform.h
	mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $< -ldl

test-pkcs11: $(SO) $(BUILD)/test-pkcs11-unload
	$(BUILD)/test-pkcs11-unload ./$(SO)

INSTALL_DIR := $(HOME)/.pkcs11_modules
install: $(SO)
	install -d $(INSTALL_DIR)
	install -m 755 $(SO) $(INSTALL_DIR)/
	@echo "installed $(notdir $(SO)) to $(INSTALL_DIR)"

clean:
	rm -rf $(BUILD)
