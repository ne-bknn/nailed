package service

import (
	"context"
	"log/slog"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// StubChallengeValidator is the PHASE 1 STUB (PLAN.md §10): it accepts every
// device-attest-01 challenge WITHOUT verifying anything. It exists only so the
// SSO → EAB → ACME → cert pipeline can run end to end before AttestationService
// lands in Phase 2. It must never reach a real deployment; wiring it logs a
// warning at startup.
type StubChallengeValidator struct{}

// Validate implements port.ChallengeValidator by unconditionally trusting.
func (StubChallengeValidator) Validate(ctx context.Context, ch domain.Challenge, authz domain.Authorization, payload []byte) (domain.AttestationResult, error) {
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
