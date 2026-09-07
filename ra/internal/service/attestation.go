package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// Attestation is the AttestationService (PLAN.md §4): it implements
// port.ChallengeValidator by verifying the device-attest-01 response exactly
// per docs/ATTESTATION.md §1 and §4 — statement trust chain, key-authorization
// binding, key properties, and identifier match — and resolves or registers
// the Device the key lives in. The TPM flow is in attestation_tpm.go, the
// App Attest flow in attestation_apple.go; internal/attest holds the pure
// crypto.
type Attestation struct {
	Trust   port.AttestTrustStore
	Devices port.DeviceRepo
	// AppleAppID is <teamID>.<bundleID>; authData.rpIdHash must be its
	// SHA-256 (RA_ATTEST_APPLE_APP_ID).
	AppleAppID string
	// AppleDevelopment also accepts the appattestdevelop AAGUID
	// (RA_ATTEST_APPLE_DEVELOPMENT).
	AppleDevelopment bool
	Now              func() time.Time
}

// ErrBadAttestation wraps every rejection; the ACME handler maps it to the
// badAttestationStatement problem with the reason as detail (draft §5).
var ErrBadAttestation = errors.New("bad attestation statement")

// badAttestation builds a rejection with a formatted reason.
func badAttestation(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBadAttestation, fmt.Sprintf(format, args...))
}

// Validate implements port.ChallengeValidator. Every failure is an error
// wrapping ErrBadAttestation (never a panic); success returns a result with
// every binding flag set, the attested SPKI, the hardware identity and the
// device id.
func (s *Attestation) Validate(
	ctx context.Context, acc domain.Account, ch domain.Challenge, authz domain.Authorization, payload []byte,
) (domain.AttestationResult, error) {
	if authz.Identifier.Type != domain.IdentifierHardwareModule {
		return domain.AttestationResult{},
			badAttestation("identifier type %q cannot be attested", authz.Identifier.Type)
	}
	hw, err := attobj.ParseHardwareModule(authz.Identifier.Value)
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	resp, err := attobj.ParseChallengeResponse(payload)
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}

	var result domain.AttestationResult
	switch resp.Object.Format {
	case attobj.FormatTPM:
		result, err = s.validateTPM(ctx, acc, ch, hw, resp)
	case attobj.FormatAppleAppAttest:
		result, err = s.validateApple(ctx, acc, ch, hw, resp)
	default:
		err = badAttestation("unsupported attestation format %q", resp.Object.Format)
	}
	if err != nil {
		return domain.AttestationResult{}, err
	}
	slog.InfoContext(ctx, "attestation verified",
		"challenge", ch.ID, "format", string(result.Format),
		"identifier", authz.Identifier.Value, "device", result.DeviceID)
	return result, nil
}

// trusted fills the result for an attestation every check passed on.
func trusted(format domain.AttestationFormat, spki []byte, serial, deviceID string) domain.AttestationResult {
	return domain.AttestationResult{
		Format:                format,
		TrustChainValid:       true,
		KeyPropertiesOK:       true,
		KeyAuthorizationMatch: true,
		DeviceIdentifierMatch: true,
		AttestedPub:           spki,
		HardwareIdentity:      serial,
		DeviceID:              deviceID,
	}
}

// deviceBySerial resolves the registry entry for a serial; found is false
// when there is none.
func (s *Attestation) deviceBySerial(ctx context.Context, serial string) (domain.Device, bool, error) {
	dev, err := s.Devices.GetBySerial(ctx, serial)
	if err == nil {
		return dev, true, nil
	}
	var nf port.NotFoundError
	if errors.As(err, &nf) {
		return domain.Device{}, false, nil
	}
	return domain.Device{}, false, err
}
