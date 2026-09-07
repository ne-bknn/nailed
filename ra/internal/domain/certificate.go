package domain

import "time"

// CertStatus is the lifecycle state of an issued certificate.
type CertStatus string

// Certificate lifecycle states. Expiry is not a state: it is derived from
// NotAfter (Expired) so the index never needs a sweeper.
const (
	CertActive  CertStatus = "active"
	CertRevoked CertStatus = "revoked"
)

// Certificate is the queryable index + lifecycle record of an issued cert
// (PLAN.md §6). OpenBao stays the source of truth for the certificate bytes and
// the CRL; this record powers "my certificates" and by-device revocation.
type Certificate struct {
	// Serial is the issued serial as OpenBao reports it (colon-separated hex).
	Serial string
	// Subject is the issued certificate subject DN, derived by PolicyService
	// from the verified SSO identity — never from client-supplied fields.
	Subject   string
	Tier      Tier
	PolicyOID string
	// DeviceID links to the attested Device; "revoke everything on this
	// laptop" resolves through it.
	DeviceID string

	NotAfter time.Time
	Status   CertStatus
	// RevokedAt / RevocationReason are set only once Status is CertRevoked.
	RevokedAt        *time.Time
	RevocationReason string
}

// Revoke marks the certificate revoked. Revocation is terminal; revoking twice
// is an invalid transition.
func (c *Certificate) Revoke(at time.Time, reason string) error {
	if c.Status == CertRevoked {
		return ErrInvalidStateTransition
	}
	c.Status = CertRevoked
	c.RevokedAt = &at
	c.RevocationReason = reason
	return nil
}

// Expired reports whether the certificate is past its validity at now.
func (c *Certificate) Expired(now time.Time) bool {
	return now.After(c.NotAfter)
}
