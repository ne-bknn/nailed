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
// before any testcontainers use; it fails only if the environment cannot be
// set.
func EnsureContainerEnv() error {
	if os.Getenv("DOCKER_HOST") != "" {
		return nil
	}
	sock := fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid())
	if !fileExists(sock) {
		return nil
	}
	if err := os.Setenv("DOCKER_HOST", "unix://"+sock); err != nil {
		return fmt.Errorf("testutil: set DOCKER_HOST: %w", err)
	}
	if os.Getenv("TESTCONTAINERS_RYUK_DISABLED") == "" {
		if err := os.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true"); err != nil {
			return fmt.Errorf("testutil: set TESTCONTAINERS_RYUK_DISABLED: %w", err)
		}
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
