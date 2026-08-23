// Package testutil holds helpers shared by integration tests.
package testutil

import (
	"fmt"
	"os"
)

// EnsureContainerEnv points testcontainers-go at rootless podman when nothing
// is configured (it only probes docker sockets on its own) and disables ryuk,
// which would need a privileged container under rootless podman — cleanup is
// handled by testcontainers.CleanupContainer instead. Call from TestMain
// before any testcontainers use.
func EnsureContainerEnv() {
	if os.Getenv("DOCKER_HOST") != "" {
		return
	}
	sock := fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid())
	if _, err := os.Stat(sock); err != nil {
		return
	}
	os.Setenv("DOCKER_HOST", "unix://"+sock)
	if os.Getenv("TESTCONTAINERS_RYUK_DISABLED") == "" {
		os.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true")
	}
}
