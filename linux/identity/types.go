package identity

import "crypto/ecdsa"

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

// Status summarizes the current identity.
type Status struct {
	HasIdentity    bool
	HasCertificate bool
	KeyType        KeyType
	PublicKey      *ecdsa.PublicKey
	CertSubject    string
}
