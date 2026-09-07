package domain

// AttestationFormat is the WebAuthn attestation statement format carried in a
// device-attest-01 challenge response (PLAN.md §2). Exactly two are accepted.
type AttestationFormat string

const (
	// AttestTPM is the WebAuthn "tpm" format (W3C WebAuthn §8.3). The client
	// assembles it around raw TPM2_Certify outputs; the TPM itself does not
	// emit WebAuthn. Linux and Windows.
	AttestTPM AttestationFormat = "tpm"
	// AttestAppleAppAttest is the "apple-appattest" format emitted by
	// DCAppAttestService and verified to Apple's App Attest root (macOS).
	AttestAppleAppAttest AttestationFormat = "apple-appattest"
)

// Valid reports whether f is an accepted attestation format.
func (f AttestationFormat) Valid() bool {
	return f == AttestTPM || f == AttestAppleAppAttest
}

// AttestationResult is the verified outcome of parsing an attestation object
// (PLAN.md §4). AttestationService fills it; nothing here re-verifies. The
// draft §8 three-way binding is spread across these flags plus the finalize-time
// CSR check — a challenge must validate only when Trusted reports true.
type AttestationResult struct {
	Format AttestationFormat
	// TrustChainValid: the statement verifies to a bundled root (TPM vendor
	// EK/AK chain or Apple App Attest root).
	TrustChainValid bool
	// KeyPropertiesOK: fixedTPM|fixedParent for TPM, SE residency for App
	// Attest — the key cannot leave the hardware it was attested in.
	KeyPropertiesOK bool
	// KeyAuthorizationMatch: the attestation nonce (qualifyingData /
	// clientDataHash) equals the stored ACME key authorization — binds the
	// attestation to this account and provides anti-replay freshness.
	KeyAuthorizationMatch bool
	// DeviceIdentifierMatch: the attested key identity equals the order's
	// hardware-module identifier (draft §5, validation step 3).
	DeviceIdentifierMatch bool

	// AttestedPub is the attested public key (SubjectPublicKeyInfo DER). At
	// finalize the CSR public key must equal it byte-for-byte.
	AttestedPub []byte
	// HardwareIdentity is the attested device identity: the EK/AK-derived
	// serial (TPM) or the App Attest keyId (macOS).
	HardwareIdentity string
	// DeviceID is the registry Device the attestation resolved to; the
	// certificate index links through it. Empty only when a tpm statement's
	// AK was certified by an x5c chain and no device is registered for it.
	DeviceID string
}

// Trusted reports whether every challenge-time binding held. The CSR-key check
// happens later, at finalize, against AttestedPub.
func (r AttestationResult) Trusted() bool {
	return r.Format.Valid() &&
		r.TrustChainValid &&
		r.KeyPropertiesOK &&
		r.KeyAuthorizationMatch &&
		r.DeviceIdentifierMatch
}
