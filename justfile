# Repo-wide entry points for the Go modules. Each module is its own go.mod
# (no go.work), so recipes loop over `modules`. The macOS app and the shared
# PKCS#11 C module have their own build paths (Xcode / pkcs11/Makefile,
# linux/Makefile for the .so).

set shell := ["bash", "-euo", "pipefail", "-c"]
set positional-arguments

go            := env("GO", "go")
golangci_lint := env("GOLANGCI_LINT", `command -v golangci-lint 2>/dev/null || echo "$HOME/go/bin/golangci-lint"`)
modules       := "enroll ra signerd linux windows"
test_modules  := "enroll ra signerd linux windows"

# Per-module environment: windows is cross-compiled, linux needs cgo for the
# simulator-backed tests and the c-archive bridge.
[private]
modenv module:
    @case "{{module}}" in \
      windows) echo "GOOS=windows GOARCH=amd64 CGO_ENABLED=0" ;; \
      linux)   echo "CGO_ENABLED=1" ;; \
      *)       echo "" ;; \
    esac

# Test environment: tests execute natively, so windows drops the cross target
# (its //go:build windows packages are skipped; the build-neutral ones run).
[private]
testenv module:
    @case "{{module}}" in \
      linux) echo "CGO_ENABLED=1" ;; \
      *)     echo "" ;; \
    esac

default: build

# Host daemon builds use the same metadata and static flags as the Debian package.
build-ra:
    python3 ../ci/scripts/build.py . bin/nailed-ra

release-ra-snapshot:
    goreleaser release --snapshot --clean --skip=publish

# Compile every module (windows cross-compiled).
build:
    for m in {{modules}}; do \
      echo "== build $m"; \
      ( cd $m && env $(just modenv $m) {{go}} build ./... ); \
    done

# golangci-lint over every module; fails on any issue.
lint:
    for m in {{modules}}; do just lint-module $m; done

# golangci-lint for one module.
lint-module module:
    @echo "== lint {{module}}"
    cd {{module}} && env $(just modenv {{module}}) {{golangci_lint}} run ./...

# Rewrite files with the configured formatters (gofumpt, goimports, gci).
fmt:
    for m in {{modules}}; do \
      echo "== fmt $m"; \
      ( cd $m && env $(just modenv $m) {{golangci_lint}} fmt ./... ); \
    done

# Fail if any file is not formatted.
fmt-check:
    for m in {{modules}}; do \
      echo "== fmt-check $m"; \
      ( cd $m && env $(just modenv $m) {{golangci_lint}} fmt --diff ./... ); \
    done

# go vet every module.
vet:
    for m in {{modules}}; do \
      echo "== vet $m"; \
      ( cd $m && env $(just modenv $m) {{go}} vet ./... ); \
    done

# Unit + property tests only (no containers).
test-short:
    for m in {{test_modules}}; do \
      echo "== test-short $m"; \
      ( cd $m && env $(just testenv $m) {{go}} test -short ./... ); \
    done

# Everything, including testcontainers-backed integration tests.
test:
    for m in {{test_modules}}; do just test-module $m; done

# All tests for one module.
test-module module *args:
    @echo "== test {{module}}"
    cd {{module}} && env $(just testenv {{module}}) {{go}} test {{args}} ./...

# Run a module's tests inside a host-network container that shares the
# container-engine socket: use this when the shell cannot reach published
# container ports (sandboxed or VPN-namespaced sessions). Extra args go to
# `go test` (default ./...).
test-podman module *args:
    scripts/test-in-podman.sh {{module}} {{args}}

# Fail if go.mod/go.sum would change under `go mod tidy`.
tidy-check:
    for m in {{modules}}; do \
      echo "== tidy-check $m"; \
      ( cd $m && tmp=$(mktemp -d) && cp go.mod go.sum "$tmp/" && \
        env $(just modenv $m) {{go}} mod tidy && \
        diff -q go.mod "$tmp/go.mod" && diff -q go.sum "$tmp/go.sum" ) \
        || { echo "go mod tidy changes $m"; exit 1; }; \
    done

# Everything CI runs: format check, lint, tidy, short tests.
check: fmt-check lint tidy-check test-short

# Build the Linux CLI and PKCS#11 module (delegates to linux/Makefile).
linux-artifacts:
    make -C linux all

# Windows test VM on the libvirt host (windows/vm/README.md):
# just vm create|wait-ready|deploy|smoke|run '<ps>'|ssh|screenshot|...
vm *args:
    windows/vm/vm.sh "$@"

# Cross-compile the Windows CLI to windows/vm/build/nailed.exe.
windows-exe:
    windows/vm/vm.sh build

clean:
    make -C linux clean
    rm -rf */.hegel
