package service

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// Enrollment is the spine (PLAN.md §4): challenge validation on one end,
// finalize → CA signing → persistence on the other.
type Enrollment struct {
	Authority  port.EnrollmentAuthority
	Orders     port.OrderRepo
	Authzs     port.AuthzRepo
	Challenges port.ChallengeRepo
	Certs      port.CertificateRepo
	CA         port.CAGateway
	Validator  port.ChallengeValidator
	Policy     *Policy
	Now        func() time.Time
	// AllowUnattestedKey skips the finalize-time "CSR key == attested key"
	// check when the authorization recorded no attested key. Only the
	// stub validator (RA_ATTESTATION=stub) produces such authorizations;
	// app.New sets this exactly when the stub is wired. Never set it with
	// service.Attestation.
	AllowUnattestedKey bool
	Management         *ManagementLinks
}

// ErrOrderNotReady maps to ACME orderNotReady: finalize before authorization.
var ErrOrderNotReady = errors.New("order is not ready")

// ErrBadCSR maps to ACME badCSR.
var ErrBadCSR = errors.New("bad csr")

// ValidateChallenge runs the ChallengeValidator over the client's response
// on behalf of acc (the order's account) and walks the challenge → authz →
// order state machines. A validator rejection invalidates the challenge and
// its authorization and is returned wrapping ErrBadAttestation (draft §5);
// success records the attested key and device on the authorization
// (docs/ATTESTATION.md §4).
func (s *Enrollment) ValidateChallenge(
	ctx context.Context, chalID string, acc domain.Account, payload []byte,
) (domain.Challenge, error) {
	ch, err := s.Challenges.Get(ctx, chalID)
	if err != nil {
		return domain.Challenge{}, err
	}
	if ch.Status != domain.ChallengePending {
		// Re-POST on a settled challenge is a no-op (idempotent accept).
		return ch, nil
	}
	authz, err := s.Authzs.Get(ctx, ch.AuthzID)
	if err != nil {
		return domain.Challenge{}, err
	}

	result, verr := s.Validator.Validate(ctx, acc, ch, authz, payload)
	if verr != nil || !result.Trusted() {
		_ = ch.TransitionTo(domain.ChallengeInvalid)
		authz.Status = domain.AuthzInvalid
		if err := s.Challenges.Update(ctx, ch); err != nil {
			return domain.Challenge{}, err
		}
		if err := s.Authzs.Update(ctx, authz); err != nil {
			return domain.Challenge{}, err
		}
		if verr == nil {
			verr = fmt.Errorf("%w: attestation not trusted", ErrBadAttestation)
		}
		return ch, fmt.Errorf("challenge validation: %w", verr)
	}

	now := s.Now()
	if err := ch.TransitionTo(domain.ChallengeValid); err != nil {
		return domain.Challenge{}, err
	}
	ch.ValidatedAt = &now
	authz.Status = domain.AuthzValid
	authz.AttestedPub = result.AttestedPub
	authz.DeviceID = result.DeviceID
	if err := s.Challenges.Update(ctx, ch); err != nil {
		return domain.Challenge{}, err
	}
	if err := s.Authzs.Update(ctx, authz); err != nil {
		return domain.Challenge{}, err
	}
	return ch, s.promoteOrder(ctx, authz.OrderID)
}

// promoteOrder moves the order to ready once every authorization is valid.
func (s *Enrollment) promoteOrder(ctx context.Context, orderID string) error {
	authzs, err := s.Authzs.ListByOrder(ctx, orderID)
	if err != nil {
		return err
	}
	for i := range authzs {
		if authzs[i].Status != domain.AuthzValid {
			return nil
		}
	}
	order, err := s.Orders.Get(ctx, orderID)
	if err != nil {
		return err
	}
	if err := order.TransitionTo(domain.OrderReady); err != nil {
		return err
	}
	return s.Orders.Update(ctx, order)
}

// Finalize checks the CSR — well-formed, self-signed, and carrying exactly
// the attested public key (PLAN.md §8 step 7, docs/ATTESTATION.md §4) —
// signs via the CA under the account's tier profile, persists the
// certificate index linked to the attested device, and completes the order.
func (s *Enrollment) Finalize(
	ctx context.Context, orderID string, acc domain.Account, csrDER []byte,
) (domain.Order, error) {
	order, err := s.readyOrder(ctx, orderID, acc)
	if err != nil {
		return domain.Order{}, err
	}
	csr, err := parseCSR(csrDER)
	if err != nil {
		return domain.Order{}, err
	}
	attested, err := s.attestedAuthz(ctx, orderID)
	if err != nil {
		return domain.Order{}, err
	}
	if err = s.checkAttestedKey(ctx, attested, csr); err != nil {
		return domain.Order{}, err
	}
	pol, err := s.Policy.For(acc.Tier)
	if err != nil {
		return domain.Order{}, err
	}

	cn := s.Policy.SubjectCN(acc)
	if s.Management != nil {
		cn, err = s.Management.CommonName(ctx, acc, attested.DeviceID)
		if err != nil {
			return domain.Order{}, err
		}
	}

	if order.State != domain.OrderProcessing {
		if err = order.TransitionTo(domain.OrderProcessing); err != nil {
			return domain.Order{}, err
		}
	}
	if len(order.CSR) > 0 && !bytes.Equal(order.CSR, csrDER) {
		return domain.Order{}, ErrBadCSR
	}
	order.CSR = csrDER
	if err = s.Orders.Update(ctx, order); err != nil {
		return domain.Order{}, err
	}

	issued, err := s.CA.Sign(ctx, port.SignRequest{
		Role:    pol.CARole,
		OrderID: order.ID, PersonID: acc.Subject, AccountHash: acc.Thumbprint,
		DeviceID: attested.DeviceID, AttestedKey: attested.AttestedPub,
		CSR:        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		CommonName: cn,
		TTL:        pol.TTL,
	})
	if err != nil {
		if s.Authority != nil {
			return domain.Order{}, err
		}
		_ = order.TransitionTo(domain.OrderInvalid)
		_ = s.Orders.Update(ctx, order)
		return domain.Order{}, err
	}
	if s.Management != nil {
		if err := checkIssuedIdentity(issued.CertPEM, cn); err != nil {
			_ = order.TransitionTo(domain.OrderInvalid)
			_ = s.Orders.Update(ctx, order)
			return domain.Order{}, err
		}
	}
	return s.recordIssued(ctx, order, acc, pol, attested, issued)
}

// readyOrder loads the order and checks it is the account's and ready for
// finalization.
func (s *Enrollment) readyOrder(ctx context.Context, orderID string, acc domain.Account) (domain.Order, error) {
	order, err := s.Orders.Get(ctx, orderID)
	if err != nil {
		return domain.Order{}, err
	}
	if order.AccountID != acc.ID {
		return domain.Order{}, errors.New("order belongs to another account")
	}
	if order.State != domain.OrderReady && (s.Authority == nil || order.State != domain.OrderProcessing) {
		return domain.Order{}, ErrOrderNotReady
	}
	return order, nil
}

// parseCSR parses the PKCS#10 request and checks its self-signature; any
// failure is ErrBadCSR.
func parseCSR(csrDER []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadCSR, err)
	}
	if err = csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadCSR, err)
	}
	return csr, nil
}

// recordIssued writes the certificate index row (linked to the attested
// device and the issuing account) and completes the order.
func (s *Enrollment) recordIssued(
	ctx context.Context, order domain.Order, acc domain.Account, pol domain.Policy,
	attested domain.Authorization, issued port.IssuedCert,
) (domain.Order, error) {
	cert := domain.Certificate{
		Serial:    issued.Serial,
		AccountID: acc.ID,
		Subject:   acc.Subject,
		Tier:      acc.Tier,
		PolicyOID: pol.PolicyOID,
		DeviceID:  attested.DeviceID,
		NotAfter:  issued.NotAfter,
		IssuedAt:  s.Now(),
		Status:    domain.CertActive,
	}
	if s.Management != nil || s.Authority != nil {
		cert.ManagementPEM = issued.CertPEM
	}
	if err := fillIssuedFields(&cert, issued.CertPEM); err != nil {
		return domain.Order{}, err
	}
	if err := s.Certs.Create(ctx, cert); err != nil {
		if s.Authority == nil {
			return domain.Order{}, err
		}
		old, readErr := s.Certs.Get(ctx, cert.Serial)
		if readErr != nil || old.AccountID != cert.AccountID || !bytes.Equal(old.ManagementPEM, cert.ManagementPEM) {
			return domain.Order{}, err
		}
	}

	order.Serial = issued.Serial
	if err := order.TransitionTo(domain.OrderValid); err != nil {
		return domain.Order{}, err
	}
	if err := s.Orders.Update(ctx, order); err != nil {
		return domain.Order{}, err
	}
	if s.Management != nil {
		if err := s.Management.Publish(ctx, cert); err != nil {
			slog.WarnContext(ctx, "certificate issued; management publication pending",
				"serial", cert.Serial, "err", err)
		}
	}
	return order, nil
}

// attestedAuthz returns the order's hardware-module authorization, the one
// whose challenge recorded the attested key.
func (s *Enrollment) attestedAuthz(ctx context.Context, orderID string) (domain.Authorization, error) {
	authzs, err := s.Authzs.ListByOrder(ctx, orderID)
	if err != nil {
		return domain.Authorization{}, err
	}
	for i := range authzs {
		if authzs[i].Identifier.Type == domain.IdentifierHardwareModule {
			return authzs[i], nil
		}
	}
	return domain.Authorization{}, errors.New("order has no hardware-module authorization")
}

// checkAttestedKey is the draft §8 "attested public key == CSR key" leg of
// the three-way binding: the SubjectPublicKeyInfo DER must match byte for
// byte.
func (s *Enrollment) checkAttestedKey(
	ctx context.Context, authz domain.Authorization, csr *x509.CertificateRequest,
) error {
	if len(authz.AttestedPub) == 0 {
		if !s.AllowUnattestedKey {
			return fmt.Errorf("%w: authorization carries no attested key", ErrBadCSR)
		}
		slog.WarnContext(ctx, "STUB attestation: finalizing without an attested key check",
			"authorization", authz.ID)
		return nil
	}
	if !bytes.Equal(csr.RawSubjectPublicKeyInfo, authz.AttestedPub) {
		return fmt.Errorf("%w: csr public key does not match the attested key", ErrBadCSR)
	}
	return nil
}
