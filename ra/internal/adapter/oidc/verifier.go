// Package oidc implements port.IdentityVerifier over go-oidc (PLAN.md §4):
// IdP discovery, cached JWKS, ID-token verification → Identity.
package oidc

import (
	"context"
	"errors"
	"fmt"

	gooidc "github.com/coreos/go-oidc/v3/oidc"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// Verifier is the port.IdentityVerifier for one issuer/client-id pair. It is
// safe for concurrent use; the JWKS is fetched lazily and refreshed on unknown
// key ids by go-oidc.
type Verifier struct {
	inner *gooidc.IDTokenVerifier
}

// New discovers the issuer and prepares the verifier. The issuer URL must
// match the ID tokens' iss claim exactly.
func New(ctx context.Context, issuer, clientID string) (*Verifier, error) {
	provider, err := gooidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc: discover %s: %w", issuer, err)
	}
	return &Verifier{inner: provider.Verifier(&gooidc.Config{ClientID: clientID})}, nil
}

// Verify implements port.IdentityVerifier.
func (v *Verifier) Verify(ctx context.Context, rawIDToken string) (domain.Identity, error) {
	token, err := v.inner.Verify(ctx, rawIDToken)
	if err != nil {
		return domain.Identity{}, fmt.Errorf("oidc: %w", err)
	}
	var claims struct {
		Email         string   `json:"email"`
		EmailVerified bool     `json:"email_verified"`
		Name          string   `json:"name"`
		Username      string   `json:"preferred_username"`
		Groups        []string `json:"groups"`
	}
	if err := token.Claims(&claims); err != nil {
		return domain.Identity{}, fmt.Errorf("oidc: claims: %w", err)
	}
	identity := domain.Identity{
		Subject:       token.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		DisplayName:   claims.Name,
		Username:      claims.Username,
		Groups:        claims.Groups,
	}
	if !identity.Valid() {
		return domain.Identity{}, errors.New("oidc: token has no subject")
	}
	return identity, nil
}
