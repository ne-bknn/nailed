package service

import (
	"context"
	"log/slog"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// StubChallengeValidator is the Phase 1 STUB (PLAN.md §10), kept for lab use
// under RA_ATTESTATION=stub: it accepts every device-attest-01 challenge
// WITHOUT verifying anything and records no attested key, so finalize runs
// with Enrollment.AllowUnattestedKey. It must never reach a real deployment;
// wiring it logs a warning at startup and on every accepted challenge.
type StubChallengeValidator struct{}

// Validate implements port.ChallengeValidator by unconditionally trusting.
func (StubChallengeValidator) Validate(
	ctx context.Context, _ domain.Account, ch domain.Challenge, authz domain.Authorization, _ []byte,
) (domain.AttestationResult, error) {
	slog.WarnContext(ctx, "STUB challenge validator accepted a challenge without attestation",
		"challenge", ch.ID, "identifier", authz.Identifier.Value)
	return domain.AttestationResult{
		Format:                domain.AttestTPM,
		TrustChainValid:       true,
		KeyPropertiesOK:       true,
		KeyAuthorizationMatch: true,
		DeviceIdentifierMatch: true,
		HardwareIdentity:      authz.Identifier.Value,
	}, nil
}
