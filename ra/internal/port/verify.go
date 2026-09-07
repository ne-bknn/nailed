package port

import (
	"context"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// IdentityVerifier validates an IdP-issued OIDC ID token and returns the
// verified identity (PLAN.md §4). Implemented by adapter/oidc over go-oidc.
type IdentityVerifier interface {
	// Verify checks signature, issuer, audience and expiry of the raw ID token
	// and returns its subject claims; any failure is an error.
	Verify(ctx context.Context, rawIDToken string) (domain.Identity, error)
}

// ChallengeValidator decides a device-attest-01 challenge (PLAN.md §4):
// service.Attestation verifies the WebAuthn attestation object
// (docs/ATTESTATION.md §1, §4); the Phase 1 stub accepts unconditionally, for
// lab use only. The payload is the client's POSTed challenge-response body.
type ChallengeValidator interface {
	// Validate verifies the response against the challenge's key
	// authorization and the authorization's identifier, on behalf of the
	// account that owns the order (its subject owns any device the
	// validator registers or resolves). A parse or trust failure is an
	// error; a well-formed but untrusted attestation is a nil error with a
	// result whose Trusted is false. Either invalidates the challenge.
	Validate(
		ctx context.Context, acc domain.Account, ch domain.Challenge, authz domain.Authorization, payload []byte,
	) (domain.AttestationResult, error)
}
