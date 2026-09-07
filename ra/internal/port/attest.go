package port

import "crypto/x509"

// AttestTrustStore holds the roots attestation statements are verified
// against (PLAN.md §4, docs/ATTESTATION.md §6). Every pool is non-nil: an
// empty pool rejects everything, whereas a nil one would make crypto/x509
// fall back to the system roots.
type AttestTrustStore interface {
	// TPMRoots are the TPM vendor EK roots (RA_ATTEST_TPM_ROOTS); EK
	// certificates presented at device registration must chain to one.
	TPMRoots() *x509.CertPool
	// AKRoots are the roots an optional tpm-statement x5c AK chain must
	// chain to (RA_ATTEST_AK_ROOTS). May be empty.
	AKRoots() *x509.CertPool
	// AppleRoot is the Apple App Attestation Root CA (embedded, or
	// RA_ATTEST_APPLE_ROOT).
	AppleRoot() *x509.CertPool
}
