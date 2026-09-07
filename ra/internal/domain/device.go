package domain

import "time"

// Platform is the device platform an attestation came from.
type Platform string

// Platforms an attestation can originate from; each maps to exactly one
// AttestationFormat (tpm for Linux/Windows, apple-appattest for macOS).
const (
	PlatformLinux   Platform = "linux"
	PlatformWindows Platform = "windows"
	PlatformMacOS   Platform = "macos"
)

// Valid reports whether p is a known platform.
func (p Platform) Valid() bool {
	return p == PlatformLinux || p == PlatformWindows || p == PlatformMacOS
}

// TPM reports whether p attests through a TPM 2.0 — the platforms that
// register an AK with the RA (docs/ATTESTATION.md §3).
func (p Platform) TPM() bool {
	return p == PlatformLinux || p == PlatformWindows
}

// ProofingState tracks in-person verification for tier-2 eligibility.
type ProofingState string

const (
	// ProofingNone means never proofed. Eligible for tier 1 only.
	ProofingNone ProofingState = "none"
	// ProofingVerified means an officer confirmed the human and the device,
	// binding the verification to this device's attested key. Tier-2 eligible.
	ProofingVerified ProofingState = "verified"
)

// Device is the registry record for a hardware-bound key (PLAN.md §4, §6). The
// device identity is established only by the attestation statement, never by
// client assertion (PLAN.md §2).
type Device struct {
	ID           string
	OwnerSubject string
	Platform     Platform
	// AttestationFormat is the WebAuthn format that established this device:
	// AttestTPM or AttestAppleAppAttest.
	AttestationFormat AttestationFormat
	// Serial is the hardware-module hwSerialNum this device is registered
	// under (docs/ATTESTATION.md §2): SHA-256 of the AK's TPMT_PUBLIC for
	// TPM, the App Attest key identifier for macOS. Unique across devices;
	// the registry key.
	Serial string

	// TPM identity (linux/windows): the AK public key, and the EK that vouches
	// for it via the manufacturer chain.
	AKPub  []byte
	EKPub  []byte
	EKCert []byte

	// App Attest identity (macOS): the attested public key and its keyId. App
	// Attest has no device serial, so keyId stands in for the hardware-module
	// hwSerialNum (PLAN.md §2).
	AttestedPub    []byte
	AppAttestKeyID string

	ProofingState ProofingState
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Tier2Eligible reports whether the device has been proofed for tier 2.
func (d Device) Tier2Eligible() bool {
	return d.ProofingState == ProofingVerified
}

// TPMRegistration is a pending privacy-CA credential activation
// (docs/ATTESTATION.md §3): the RA has verified the EK certificate, wrapped a
// secret to the EK for the named AK, and waits for the TPM to hand it back.
// Single-use and short-lived; the secret is stored only as a hash.
type TPMRegistration struct {
	ID       string
	Subject  string
	Platform Platform
	// EKCert is the vendor-issued EK certificate (DER).
	EKCert []byte
	// AKPub is the AK's TPMT_PUBLIC (no size prefix).
	AKPub []byte
	// SecretHash is SHA-256 of the activation secret.
	SecretHash  []byte
	ExpiresAt   time.Time
	ActivatedAt *time.Time
	CreatedAt   time.Time
}

// Usable reports whether the registration may still be activated at now.
func (r TPMRegistration) Usable(now time.Time) error {
	if r.ActivatedAt != nil {
		return ErrAlreadyConsumed
	}
	if !now.Before(r.ExpiresAt) {
		return ErrExpired
	}
	return nil
}
