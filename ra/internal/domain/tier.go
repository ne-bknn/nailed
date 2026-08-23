package domain

import "time"

// Tier is the assurance tier of an enrollment (PLAN.md §1). The transport is
// identical across tiers; only the authorization gate and issued profile differ.
// Relying parties distinguish tiers by the certificate policy OID.
type Tier string

const (
	// Tier1 is gated by SSO + device attestation. Short-TTL cert, policy OID A.
	Tier1 Tier = "tier1"
	// Tier2 additionally requires in-person proofing bound to a verified
	// device. Policy OID B.
	Tier2 Tier = "tier2"
)

// Valid reports whether t is a known tier.
func (t Tier) Valid() bool {
	return t == Tier1 || t == Tier2
}

// Policy is the issuance profile a Tier maps onto (PLAN.md §4, §7). PolicyService
// derives the concrete sign request from this; the OpenBao role is the backstop.
type Policy struct {
	Tier Tier
	// CARole is the OpenBao PKI role to sign under (e.g. "tier1", "tier2").
	CARole string
	// PolicyOID is the certificate policy OID relying parties key tier off of.
	PolicyOID string
	// TTL is the issued certificate validity. Kept short so the CRL stays lean.
	TTL time.Duration
	// ExtKeyUsageOIDs are the EKUs to assert (at minimum clientAuth,
	// 1.3.6.1.5.5.7.3.2).
	ExtKeyUsageOIDs []string
	// EmbedDeviceIdentifier controls whether the hardware-module otherName SAN
	// is placed in the cert. Default false: privacy-preserving issuance (§7).
	EmbedDeviceIdentifier bool
}
