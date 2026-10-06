package domain

import (
	"strconv"
	"time"
)

// CertStatus is the lifecycle state of an issued certificate.
type CertStatus string

// Certificate lifecycle states. Expiry is not a state: it is derived from
// NotAfter (Expired) so the index never needs a sweeper.
const (
	CertActive  CertStatus = "active"
	CertRevoked CertStatus = "revoked"
)

// CRLReason is the RFC 5280 §5.3.1 CRLReason code recorded on revocation and
// accepted from clients at revokeCert (RFC 8555 §7.6).
type CRLReason int

// CRLReason values. 7 is unassigned; cACompromise and removeFromCRL are CA
// operator decisions no client may request.
const (
	ReasonUnspecified          CRLReason = 0
	ReasonKeyCompromise        CRLReason = 1
	ReasonCACompromise         CRLReason = 2
	ReasonAffiliationChanged   CRLReason = 3
	ReasonSuperseded           CRLReason = 4
	ReasonCessationOfOperation CRLReason = 5
	ReasonCertificateHold      CRLReason = 6
	ReasonRemoveFromCRL        CRLReason = 8
	ReasonPrivilegeWithdrawn   CRLReason = 9
	ReasonAACompromise         CRLReason = 10
)

// Allowed reports whether a client (ACME account, certificate key holder or
// portal user) may request this reason. RFC 8555 §7.6 lets the server reject
// any subset; we reject cACompromise, removeFromCRL and the unassigned codes.
func (r CRLReason) Allowed() bool {
	switch r {
	case ReasonUnspecified, ReasonKeyCompromise, ReasonAffiliationChanged, ReasonSuperseded,
		ReasonCessationOfOperation, ReasonCertificateHold, ReasonPrivilegeWithdrawn, ReasonAACompromise:
		return true
	case ReasonCACompromise, ReasonRemoveFromCRL:
		return false
	default:
		return false
	}
}

// String is the RFC 5280 enumeration name, or "reason(N)" for unknown codes.
func (r CRLReason) String() string {
	switch r {
	case ReasonUnspecified:
		return "unspecified"
	case ReasonKeyCompromise:
		return "keyCompromise"
	case ReasonCACompromise:
		return "cACompromise"
	case ReasonAffiliationChanged:
		return "affiliationChanged"
	case ReasonSuperseded:
		return "superseded"
	case ReasonCessationOfOperation:
		return "cessationOfOperation"
	case ReasonCertificateHold:
		return "certificateHold"
	case ReasonRemoveFromCRL:
		return "removeFromCRL"
	case ReasonPrivilegeWithdrawn:
		return "privilegeWithdrawn"
	case ReasonAACompromise:
		return "aACompromise"
	default:
		return "reason(" + strconv.Itoa(int(r)) + ")"
	}
}

// Certificate is the queryable index + lifecycle record of an issued cert
// (PLAN.md §6). OpenBao stays the source of truth for the certificate bytes and
// the CRL; this record powers "my certificates", ARI, and by-device and
// by-account revocation.
type Certificate struct {
	// Serial is the issued serial as OpenBao reports it (colon-separated hex).
	Serial string
	// ManagementPEM is the public certificate retained for central publication; nil for standalone issuance.
	ManagementPEM []byte
	// AccountID is the ACME account the certificate was issued to. revokeCert
	// with kid must come from it (RFC 8555 §7.6); empty for rows indexed
	// before the lifecycle migration.
	AccountID string
	// Subject is the owning OIDC subject. It remains stable when the certificate CN identifies a device.
	Subject   string
	Tier      Tier
	PolicyOID string
	// DeviceID links to the attested Device; "revoke everything on this
	// laptop" resolves through it.
	DeviceID string

	NotBefore time.Time
	NotAfter  time.Time
	// IssuedAt is when the RA recorded the issuance (≈ NotBefore minus the
	// CA's backdating).
	IssuedAt time.Time
	// ARICertID is the RFC 9773 certificate identifier
	// (base64url(AKI) "." base64url(serial)); the renewalInfo lookup key.
	ARICertID string

	Status CertStatus
	// RevokedAt, ReasonCode and RevocationReason are set only once Status is
	// CertRevoked. ReasonCode is what goes on the CRL; RevocationReason is the
	// free-text audit note (who / which path).
	RevokedAt        *time.Time
	ReasonCode       CRLReason
	RevocationReason string
}

// Revoke marks the certificate revoked. Revocation is terminal; revoking twice
// is an invalid transition.
func (c *Certificate) Revoke(at time.Time, code CRLReason, reason string) error {
	if c.Status == CertRevoked {
		return ErrInvalidStateTransition
	}
	c.Status = CertRevoked
	c.RevokedAt = &at
	c.ReasonCode = code
	c.RevocationReason = reason
	return nil
}

// Expired reports whether the certificate is past its validity at now.
func (c *Certificate) Expired(now time.Time) bool {
	return now.After(c.NotAfter)
}

// Active reports whether the certificate is neither revoked nor expired at
// now — the set by-device revocation operates on.
func (c *Certificate) Active(now time.Time) bool {
	return c.Status == CertActive && !c.Expired(now)
}
