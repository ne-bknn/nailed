#!/usr/bin/env bash
# Run a module's tests inside a container that shares the host network
# namespace and the container-engine socket, so testcontainers-backed
# integration tests work even when this shell cannot see the host's published
# ports (e.g. a sandboxed or VPN-namespaced session). Rootless podman (its API
# socket) or docker both work.
#
#   scripts/test-in-podman.sh <module> [go test args...]
#   scripts/test-in-podman.sh ra ./internal/app/ -run TestEnrollmentE2E -count=1
set -euo pipefail

module=${1:?usage: $0 <module> [go test args...]}
shift
repo=$(cd "$(dirname "$0")/.." && pwd)
image=${NAILED_TEST_IMAGE:-localhost/nailed-gotest:1.26}
base_image=${NAILED_TEST_BASE_IMAGE:-docker.io/library/golang:1.26}
gomodcache=${GOMODCACHE:-$(go env GOMODCACHE 2>/dev/null || echo "$HOME/go/pkg/mod")}
gocache=${NAILED_PODMAN_GOCACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/nailed-podman-gobuild}
mkdir -p "$gomodcache" "$gocache"

# Engine: prefer podman's rootless API socket (talk to it with --remote so the
# CLI never initialises libpod locally), else docker.
sock=${DOCKER_HOST:-}
sock=${sock#unix://}
if [[ -z "$sock" ]]; then
  sock=/run/user/$(id -u)/podman/podman.sock
  [[ -S $sock ]] || sock=/var/run/docker.sock
fi
if command -v podman >/dev/null && [[ $sock == *podman* ]]; then
  engine=(podman --remote --url "unix://$sock")
else
  engine=(docker)
fi

# Build the runner image by run + commit rather than `build`: rootless
# buildah needs an overlay mount for the build context, which hardened
# kernels refuse. The recipe is scripts/podman-test/Containerfile in spirit.
if ! "${engine[@]}" image inspect "$image" >/dev/null 2>&1; then
  echo "building $image from $base_image" >&2
  tmp="nailed-gotest-build-$$"
  "${engine[@]}" run --name "$tmp" --network=host "$base_image" sh -ec \
    'apt-get update -qq && apt-get install -y -qq --no-install-recommends libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*'
  "${engine[@]}" commit -q \
    -c 'ENV GOFLAGS=-buildvcs=false' \
    -c 'ENV TESTCONTAINERS_RYUK_DISABLED=true' \
    -c 'ENV DOCKER_HOST=unix:///var/run/podman.sock' \
    "$tmp" "$image" >/dev/null
  "${engine[@]}" rm "$tmp" >/dev/null
fi

env_args=(-e CGO_ENABLED=1)
[[ -n "${GOFLAGS:-}" ]] && env_args+=(-e "GOFLAGS=$GOFLAGS -buildvcs=false")
exec "${engine[@]}" run --rm --network=host \
  -v "$repo:/src" \
  -v "$gomodcache:/go/pkg/mod" \
  -v "$gocache:/root/.cache/go-build" \
  -v "$sock:/var/run/podman.sock" \
  "${env_args[@]}" \
  -w "/src/$module" \
  "$image" go test "${@:-./...}"
