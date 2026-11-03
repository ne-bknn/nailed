// Package port defines the interfaces services depend on and adapters
// implement (PLAN.md §4). Nothing here holds logic.
package port

import (
	"context"
	"errors"
	"time"
)

// ErrEnrollmentDenied requires fresh interactive approval at control.
var ErrEnrollmentDenied = errors.New("enrollment requires browser approval")

// ErrAlreadyRevoked may be returned by CAGateway.Revoke when the CA already
// holds the serial as revoked. RevocationService treats it as success and
// still marks the index, so a partial earlier revocation converges.
var ErrAlreadyRevoked = errors.New("certificate already revoked at the CA")

// SignRequest is a fully-derived issuance request. PolicyService produces it
// from the verified identity + tier; the gateway adds nothing. The CA role is
// the enforcement backstop behind the policy decision (PLAN.md §7).
type SignRequest struct {
	OrderID, PersonID, AccountHash, DeviceID string
	AttestedKey                              []byte
	// Role is the CA-side role to sign under (e.g. "tier1").
	Role string
	// CSR is the PEM-encoded PKCS#10 request. The CA never sees a private key.
	CSR []byte
	// CommonName is the subject CN, derived by policy — not taken from the CSR.
	CommonName string
	TTL        time.Duration
}

// IssuedCert is the CA's answer to a SignRequest.
type IssuedCert struct {
	// CertPEM is the issued end-entity certificate.
	CertPEM []byte
	// ChainPEM is the issuing chain (intermediate up to root), PEM-concatenated.
	ChainPEM []byte
	// Serial is the CA's serial representation (colon-separated hex).
	Serial   string
	NotAfter time.Time
}

// CAGateway is the RA's only path to the CA (PLAN.md §2: the RA decides, the
// CA only signs; the CA is never exposed to clients).
type CAGateway interface {
	// Sign submits a CSR under the given role and returns the issued cert.
	Sign(ctx context.Context, req SignRequest) (IssuedCert, error)
	// Certificate returns an issued certificate (PEM) by serial. The CA is the
	// source of truth for cert bytes (PLAN.md §6); the ACME certificate
	// endpoint serves through this.
	Certificate(ctx context.Context, serial string) ([]byte, error)
	// CAChain returns the CA certificate chain, PEM-concatenated.
	CAChain(ctx context.Context) ([]byte, error)
	// Revoke revokes by serial and reports the CA-recorded revocation time.
	Revoke(ctx context.Context, serial string) (time.Time, error)
	// CRL returns the current DER-encoded CRL, ready for the CRLDP.
	CRL(ctx context.Context) ([]byte, error)
}

// EnrollmentAuthority checks control-owned grants or bounded renewal authority.
type EnrollmentAuthority interface {
	AuthorizeAccount(context.Context, string, string, bool) error
}
