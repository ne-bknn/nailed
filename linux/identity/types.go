package identity

import (
	"crypto/ecdsa"
	"time"

	"github.com/ne-bknn/nailed/linux/internal/store"
)

// KeyType describes how a key is protected. A generic TPM key is either
// PIN-protected (authValue) or unprotected; there is no biometric/user-presence
// gating as on a Secure Enclave.
type KeyType int

const (
	// NoAuth means the key has no authValue and signs without a PIN.
	NoAuth KeyType = iota
	// PIN means the key's authValue must be supplied (via Login) before signing.
	PIN
)

// String is the internal, honest name.
func (k KeyType) String() string {
	switch k {
	case PIN:
		return "pin"
	default:
		return "no-auth"
	}
}

// Wire is the value reported over the PKCS#11 socket protocol. NoAuth reuses the
// existing "user-presence" path purely because that is what makes the C module
// advertise a protected auth path and skip the PKCS#11 PIN prompt; on a TPM it
// means "no auth", not a presence check.
func (k KeyType) Wire() string {
	switch k {
	case PIN:
		return "application-password"
	default:
		return "user-presence"
	}
}

// GenerateOpts controls identity creation.
type GenerateOpts struct {
	// PIN, if non-empty, becomes the key's authValue (KeyType PIN). Empty means
	// a NoAuth key.
	PIN []byte
	// Force overwrites an existing identity instead of failing.
	Force bool
}

// Device is the persisted TPM device registration (docs/ATTESTATION.md §3).
type Device = store.Device

// Account is the persisted ACME account record (docs/ATTESTATION.md §5).
type Account = store.Account

// Status summarizes the current identity and its lifecycle records.
type Status struct {
	HasIdentity    bool
	HasCertificate bool
	KeyType        KeyType
	PublicKey      *ecdsa.PublicKey
	CertSubject    string
	// CertNotBefore and CertNotAfter are zero without a certificate.
	CertNotBefore time.Time
	CertNotAfter  time.Time
	HasChain      bool

	// HasAK reports a stored attestation key; HardwareModule is the order
	// identifier derived from it.
	HasAK          bool
	HardwareModule string

	// Device is set when the AK is registered with an RA.
	HasDevice bool
	Device    Device

	// Account is set when an ACME account is persisted for SSO-less renewal.
	HasAccount bool
	Account    Account
}
