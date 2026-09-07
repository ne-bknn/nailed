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
}

// Tier2Eligible reports whether the device has been proofed for tier 2.
func (d Device) Tier2Eligible() bool {
	return d.ProofingState == ProofingVerified
}
