package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/attest"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/rnd"
)

// TPMRegistration is the privacy CA (docs/ATTESTATION.md §3): Register
// verifies the vendor EK certificate and the AK template and wraps a secret
// to the EK for that AK; Activate accepts the secret the TPM recovered —
// proof that the AK lives on the TPM the EK certifies — and registers the
// device.
type TPMRegistration struct {
	Trust         port.AttestTrustStore
	Devices       port.DeviceRepo
	Registrations port.TPMRegistrationRepo
	// TTL bounds the register → activate window; zero selects
	// DefaultRegistrationTTL.
	TTL time.Duration
	Now func() time.Time
}

// DefaultRegistrationTTL is the §3 "~5 minutes".
const DefaultRegistrationTTL = 5 * time.Minute

// activationSecretLen is the credential secret size; 32 bytes is the
// largest digest a TPM is guaranteed to carry through ActivateCredential.
const activationSecretLen = 32

// Registration errors, mapped by the portal controller (§3): 400 for
// ErrBadRegistration, 403 untrusted_ek, 403 activation_failed, 410 for an
// expired or spent registration.
var (
	ErrBadRegistration     = errors.New("malformed registration")
	ErrUntrustedEK         = errors.New("untrusted ek")
	ErrActivationFailed    = errors.New("activation failed")
	ErrRegistrationExpired = errors.New("registration expired")
)

// RegistrationChallenge is what the client feeds to TPM2_ActivateCredential.
// Both blobs are the TPM2B forms, size prefix included.
type RegistrationChallenge struct {
	ID              string
	CredentialBlob  []byte
	EncryptedSecret []byte
	ExpiresAt       time.Time
}

// Register starts a registration for the identity's device.
func (s *TPMRegistration) Register(
	ctx context.Context, identity domain.Identity, platform domain.Platform, ekCertDER, akPubArea []byte,
) (RegistrationChallenge, error) {
	if !identity.Valid() {
		return RegistrationChallenge{}, errors.New("register: identity without subject")
	}
	if !platform.TPM() {
		return RegistrationChallenge{},
			fmt.Errorf("%w: platform %q does not register a TPM", ErrBadRegistration, platform)
	}
	akPub, err := attest.ParsePublic(akPubArea)
	if err != nil {
		return RegistrationChallenge{}, fmt.Errorf("%w: ak_pub: %w", ErrBadRegistration, err)
	}
	if err = attest.CheckAKAttributes(akPub.ObjectAttributes); err != nil {
		return RegistrationChallenge{}, fmt.Errorf("%w: ak_pub: %w", ErrBadRegistration, err)
	}
	ekCert, err := attest.VerifyEKCert(ekCertDER, s.Trust.TPMRoots(), s.Now())
	if err != nil {
		return RegistrationChallenge{}, fmt.Errorf("%w: %w", ErrUntrustedEK, err)
	}

	secret, err := rnd.Bytes(activationSecretLen)
	if err != nil {
		return RegistrationChallenge{}, err
	}
	credBlob, encSecret, err := attest.MakeCredential(akPub, ekCert.PublicKey, secret)
	if err != nil {
		return RegistrationChallenge{}, fmt.Errorf("%w: %w", ErrBadRegistration, err)
	}
	id, err := rnd.Token()
	if err != nil {
		return RegistrationChallenge{}, err
	}
	ttl := s.TTL
	if ttl == 0 {
		ttl = DefaultRegistrationTTL
	}
	now := s.Now()
	secretHash := sha256.Sum256(secret)
	reg := domain.TPMRegistration{
		ID:         id,
		Subject:    identity.Subject,
		Platform:   platform,
		EKCert:     ekCertDER,
		AKPub:      akPubArea,
		SecretHash: secretHash[:],
		ExpiresAt:  now.Add(ttl),
		CreatedAt:  now,
	}
	if err := s.Registrations.Create(ctx, reg); err != nil {
		return RegistrationChallenge{}, err
	}
	slog.InfoContext(ctx, "tpm registration started",
		"registration", id, "subject", identity.Subject, "platform", string(platform))
	return RegistrationChallenge{
		ID: id, CredentialBlob: credBlob, EncryptedSecret: encSecret, ExpiresAt: reg.ExpiresAt,
	}, nil
}

// Activate completes a registration. The registration is spent before the
// secret is compared, so a wrong secret gets exactly one attempt; a
// registration by another subject is reported as not found.
func (s *TPMRegistration) Activate(
	ctx context.Context, identity domain.Identity, id string, secret []byte,
) (domain.Device, error) {
	reg, err := s.Registrations.Get(ctx, id)
	if err != nil {
		return domain.Device{}, err
	}
	if reg.Subject != identity.Subject {
		return domain.Device{}, port.NotFoundError{Entity: "registration"}
	}
	now := s.Now()
	if err = reg.Usable(now); err != nil {
		return domain.Device{}, fmt.Errorf("%w: %w", ErrRegistrationExpired, err)
	}
	spent, err := s.Registrations.Activate(ctx, id, now)
	if err != nil {
		return domain.Device{}, err
	}
	if !spent {
		return domain.Device{}, fmt.Errorf("%w: already activated", ErrRegistrationExpired)
	}
	got := sha256.Sum256(secret)
	if subtle.ConstantTimeCompare(got[:], reg.SecretHash) != 1 {
		return domain.Device{}, fmt.Errorf("%w: secret mismatch", ErrActivationFailed)
	}

	ekCert, err := attest.VerifyEKCert(reg.EKCert, s.Trust.TPMRoots(), now)
	if err != nil {
		return domain.Device{}, fmt.Errorf("%w: %w", ErrUntrustedEK, err)
	}
	devID, err := rnd.Token()
	if err != nil {
		return domain.Device{}, err
	}
	dev, err := s.Devices.Upsert(ctx, domain.Device{
		ID:                devID,
		OwnerSubject:      reg.Subject,
		Platform:          reg.Platform,
		AttestationFormat: domain.AttestTPM,
		Serial:            attobj.TPMSerial(reg.AKPub),
		AKPub:             reg.AKPub,
		EKPub:             ekCert.RawSubjectPublicKeyInfo,
		EKCert:            reg.EKCert,
		ProofingState:     domain.ProofingNone,
	})
	if err != nil {
		return domain.Device{}, err
	}
	slog.InfoContext(ctx, "tpm device registered",
		"registration", id, "device", dev.ID, "subject", dev.OwnerSubject, "serial", dev.Serial)
	return dev, nil
}
