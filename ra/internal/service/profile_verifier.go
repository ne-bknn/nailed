package service

import (
	"context"
	"log/slog"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// ProfileVerifier publishes display labels after verification succeeds.
// Labels are best effort: a failed update is retried on the next SSO request.
type ProfileVerifier struct {
	Verifier   port.IdentityVerifier
	Management port.Management
}

// Verify keeps authentication independent of the availability of profile labels.
func (v ProfileVerifier) Verify(ctx context.Context, token string) (domain.Identity, error) {
	identity, err := v.Verifier.Verify(ctx, token)
	if err != nil {
		return domain.Identity{}, err
	}
	updateCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := v.Management.UpdateProfile(updateCtx, identity); err != nil {
		slog.WarnContext(ctx, "could not update management profile; next SSO request will retry", "err", err)
	}
	return identity, nil
}
