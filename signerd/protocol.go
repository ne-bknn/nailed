// Package signerd implements the PostgreSQL-backed, profile-bounded signer.
package signerd

import (
	"errors"
	"time"
)

var (
	ErrInvalid   = errors.New("invalid signing request")
	ErrConflict  = errors.New("idempotency or installation conflict")
	ErrForbidden = errors.New("operation not authorized")
	ErrNotFound  = errors.New("record not found")
)

const (
	ManagementService = "management-service-v1"
	VPNClient         = "vpn-client-v1"
	VPNServer         = "vpn-server-v1"
)

// Request contains explicit profile fields. The CSR contributes only a verified
// public key. RenewalFrom is set by the server, never accepted from wire input.
type Request struct {
	RequestID       string   `json:"request_id"`
	Profile         string   `json:"profile"`
	CSR             []byte   `json:"csr_der"`
	Identity        string   `json:"identity,omitempty"`
	CommonName      string   `json:"common_name,omitempty"`
	DNSNames        []string `json:"dns_names,omitempty"`
	IPAddresses     []string `json:"ip_addresses,omitempty"`
	LifetimeSeconds int64    `json:"lifetime_seconds"`
	RenewalFrom     string   `json:"renewal_from,omitempty"`
}

// Result is returned only after its exact certificate and audit are committed.
type Result struct {
	Fingerprint    string `json:"fingerprint"`
	CertificatePEM string `json:"certificate_pem"`
	IssuerPEM      string `json:"issuer_pem"`
}

// RevokeRequest permanently revokes one issued certificate.
type RevokeRequest struct {
	RequestID   string `json:"request_id"`
	Fingerprint string `json:"fingerprint"`
	Reason      int    `json:"reason"`
}

// RevocationResult distinguishes persistence from CRL publication.
type RevocationResult struct {
	RevokedAt    time.Time `json:"revoked_at"`
	CRLPublished bool      `json:"crl_published"`
}

// Renewal contains only a new key-possession request and idempotency key.
type Renewal struct {
	RequestID string `json:"request_id"`
	CSR       []byte `json:"csr_der"`
}
