// Package tpmtest backs a tpmkey.Opener with the software TPM simulator so
// the identity, tpmkey and CLI tests run without hardware, and plays the TPM
// vendor (EK certificate provisioning) for tests that register a device with
// an RA. It is exported so the cross-module end-to-end test in the ra module
// can drive the real Linux client code against the RA; it stays test-only
// (it pulls in go-tpm-tools, which never reaches the shipped binaries) and
// has no production importer.
package tpmtest

import (
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/ne-bknn/nailed/linux/internal/tpmkey"
)

// The EK template kinds, re-exported so callers outside the linux module
// (which cannot name the internal tpmkey.EKKind type) can still pick one.
const (
	// EKRSA is the RSA-2048 EK (certificate at NV 0x01C00002).
	EKRSA = tpmkey.EKRSA
	// EKECC is the ECC NIST P-256 EK (certificate at NV 0x01C0000A).
	EKECC = tpmkey.EKECC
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
