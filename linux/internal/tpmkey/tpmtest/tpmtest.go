// Package tpmtest backs a tpmkey.Opener with the software TPM simulator so
// the identity, tpmkey and CLI tests run without hardware. Test-only: it
// pulls in go-tpm-tools, which never reaches the shipped binaries.
package tpmtest

import (
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/ne-bknn/nailed/linux/internal/tpmkey"
)

// nopCloser keeps the shared simulator alive across the per-call opens that
// the production code performs against a real device.
type nopCloser struct{ transport.TPMCloser }

// Close is a no-op: the simulator is closed once by the test cleanup.
func (nopCloser) Close() error { return nil }

// Opener returns an Opener over a fresh simulator that lives until the test
// ends. Every open hands out the same simulator, mirroring one physical TPM
// behind /dev/tpmrm0.
func Opener(tb testing.TB) tpmkey.Opener {
	tb.Helper()
	sim, err := simulator.Get()
	if err != nil {
		tb.Fatalf("get simulator: %v", err)
	}
	tb.Cleanup(func() { _ = sim.Close() })
	tpm := transport.FromReadWriteCloser(sim)
	return func() (transport.TPMCloser, error) { return nopCloser{tpm}, nil }
}
