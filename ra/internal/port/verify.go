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

// ChallengeValidator decides a device-attest-01 challenge (PLAN.md §4). In
// Phase 2 this is AttestationService verifying the WebAuthn attestation
// object; Phase 1 wires the stub validator. The payload is the client's POSTed
// challenge-response body (the attObj JSON once attestation lands).
type ChallengeValidator interface {
	// Validate verifies the response against the challenge's key
	// authorization and the authorization's identifier. A parse or trust
	// failure is an error; a well-formed but untrusted attestation is a nil
	// error with a result whose Trusted is false. Either invalidates the
	// challenge.
	Validate(
		ctx context.Context, ch domain.Challenge, authz domain.Authorization, payload []byte,
	) (domain.AttestationResult, error)
}
