package service

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// Enrollment is the spine (PLAN.md §4): challenge validation on one end,
// finalize → CA signing → persistence on the other.
type Enrollment struct {
	Orders     port.OrderRepo
	Authzs     port.AuthzRepo
	Challenges port.ChallengeRepo
	Certs      port.CertificateRepo
	CA         port.CAGateway
	Validator  port.ChallengeValidator
	Policy     *Policy
	Now        func() time.Time
}

// ErrOrderNotReady maps to ACME orderNotReady: finalize before authorization.
var ErrOrderNotReady = errors.New("order is not ready")

// ErrBadCSR maps to ACME badCSR.
var ErrBadCSR = errors.New("bad csr")

// ValidateChallenge runs the ChallengeValidator over the client's response and
// walks the challenge → authz → order state machines. A validator rejection
// invalidates the challenge and its authorization.
func (s *Enrollment) ValidateChallenge(ctx context.Context, chalID string, payload []byte) (domain.Challenge, error) {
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

	result, verr := s.Validator.Validate(ctx, ch, authz, payload)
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
			verr = errors.New("attestation not trusted")
		}
		return ch, fmt.Errorf("challenge validation: %w", verr)
	}

	now := s.Now()
	if err := ch.TransitionTo(domain.ChallengeValid); err != nil {
		return domain.Challenge{}, err
	}
	ch.ValidatedAt = &now
	authz.Status = domain.AuthzValid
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
	for _, a := range authzs {
		if a.Status != domain.AuthzValid {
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

// Finalize checks the CSR, signs via the CA under the account's tier profile,
// persists the certificate index, and completes the order. Phase 2 adds the
// CSR-key == attested-key check here (PLAN.md §8 step 7).
func (s *Enrollment) Finalize(
	ctx context.Context, orderID string, acc domain.Account, csrDER []byte,
) (domain.Order, error) {
	order, err := s.Orders.Get(ctx, orderID)
	if err != nil {
		return domain.Order{}, err
	}
	if order.AccountID != acc.ID {
		return domain.Order{}, errors.New("order belongs to another account")
	}
	if order.State != domain.OrderReady {
		return domain.Order{}, ErrOrderNotReady
	}

	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return domain.Order{}, fmt.Errorf("%w: %w", ErrBadCSR, err)
	}
	if err = csr.CheckSignature(); err != nil {
		return domain.Order{}, fmt.Errorf("%w: %w", ErrBadCSR, err)
	}

	pol, err := s.Policy.For(acc.Tier)
	if err != nil {
		return domain.Order{}, err
	}

	err = order.TransitionTo(domain.OrderProcessing)
	if err != nil {
		return domain.Order{}, err
	}
	order.CSR = csrDER
	err = s.Orders.Update(ctx, order)
	if err != nil {
		return domain.Order{}, err
	}

	issued, err := s.CA.Sign(ctx, port.SignRequest{
		Role:       pol.CARole,
		CSR:        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		CommonName: s.Policy.SubjectCN(acc),
		TTL:        pol.TTL,
	})
	if err != nil {
		_ = order.TransitionTo(domain.OrderInvalid)
		_ = s.Orders.Update(ctx, order)
		return domain.Order{}, err
	}

	cert := domain.Certificate{
		Serial:    issued.Serial,
		AccountID: acc.ID,
		Subject:   s.Policy.SubjectCN(acc),
		Tier:      acc.Tier,
		PolicyOID: pol.PolicyOID,
		NotAfter:  issued.NotAfter,
		IssuedAt:  s.Now(),
		Status:    domain.CertActive,
	}
	if err := fillIssuedFields(&cert, issued.CertPEM); err != nil {
		return domain.Order{}, err
	}
	if err := s.Certs.Create(ctx, cert); err != nil {
		return domain.Order{}, err
	}

	order.Serial = issued.Serial
	if err := order.TransitionTo(domain.OrderValid); err != nil {
		return domain.Order{}, err
	}
	if err := s.Orders.Update(ctx, order); err != nil {
		return domain.Order{}, err
	}
	return order, nil
}
