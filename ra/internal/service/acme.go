package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/rnd"
)

// ACME orchestrates the RFC 8555 order lifecycle (PLAN.md §4). Thin protocol
// state handling; authorization decisions live in Enrollment/AccountBinding.
type ACME struct {
	Authority  port.EnrollmentAuthority
	Nonces     port.NonceRepo
	Accounts   port.AccountRepo
	Orders     port.OrderRepo
	Authzs     port.AuthzRepo
	Challenges port.ChallengeRepo
	NonceTTL   time.Duration
	OrderTTL   time.Duration
	Now        func() time.Time
}

// ErrBadIdentifiers maps to ACME malformed / unsupportedIdentifier.
var ErrBadIdentifiers = errors.New("unsupported identifiers")

// NewNonce issues a fresh anti-replay nonce.
func (s *ACME) NewNonce(ctx context.Context) (string, error) {
	n, err := s.Nonces.Issue(ctx, s.Now().Add(s.NonceTTL))
	if err != nil {
		return "", err
	}
	return n.Value, nil
}

// ConsumeNonce spends a nonce; false means badNonce.
func (s *ACME) ConsumeNonce(ctx context.Context, value string) (bool, error) {
	if value == "" {
		return false, nil
	}
	return s.Nonces.Consume(ctx, value)
}

// Account resolves an account by id (the kid path element).
func (s *ACME) Account(ctx context.Context, id string) (domain.Account, error) {
	return s.Accounts.Get(ctx, id)
}

// NewOrder creates a pending order with one authorization and one
// device-attest-01 challenge per identifier. Orders must carry exactly one
// hardware-module identifier; permanent-identifier is optional (draft §4,
// PLAN.md §2).
func (s *ACME) NewOrder(
	ctx context.Context, acc domain.Account, identifiers []domain.Identifier,
) (domain.Order, []domain.Authorization, []domain.Challenge, error) {
	if s.Authority != nil {
		if err := s.Authority.AuthorizeAccount(ctx, acc.Subject, acc.Thumbprint, true); err != nil {
			return domain.Order{}, nil, nil, err
		}
	}
	if !acc.Active() {
		return domain.Order{}, nil, nil, errors.New("account is not active")
	}
	if err := validateIdentifiers(identifiers); err != nil {
		return domain.Order{}, nil, nil, err
	}

	now := s.Now()
	orderID, err := rnd.Token()
	if err != nil {
		return domain.Order{}, nil, nil, err
	}
	order := domain.Order{
		ID:          orderID,
		AccountID:   acc.ID,
		Identifiers: identifiers,
		State:       domain.OrderPending,
		ExpiresAt:   now.Add(s.OrderTTL),
		CreatedAt:   now,
	}
	if err := s.Orders.Create(ctx, order); err != nil {
		return domain.Order{}, nil, nil, err
	}

	var authzs []domain.Authorization
	var challenges []domain.Challenge
	for _, ident := range identifiers {
		authz, ch, err := s.createAuthz(ctx, order, ident, acc.Thumbprint)
		if err != nil {
			return domain.Order{}, nil, nil, err
		}
		authzs = append(authzs, authz)
		challenges = append(challenges, ch)
	}
	return order, authzs, challenges, nil
}

// validateIdentifiers enforces the order shape: every identifier is a known
// type with a value, exactly one is hardware-module, and every
// hardware-module value matches the draft §4.1 grammar (rejected as
// malformed otherwise, docs/ATTESTATION.md §2).
func validateIdentifiers(identifiers []domain.Identifier) error {
	hardwareModules := 0
	for _, id := range identifiers {
		switch id.Type {
		case domain.IdentifierHardwareModule:
			hardwareModules++
			if _, err := attobj.ParseHardwareModule(id.Value); err != nil {
				return fmt.Errorf("%w: %w", ErrBadIdentifiers, err)
			}
		case domain.IdentifierPermanent:
		default:
			return fmt.Errorf("%w: %q", ErrBadIdentifiers, id.Type)
		}
		if id.Value == "" {
			return fmt.Errorf("%w: empty value", ErrBadIdentifiers)
		}
	}
	if hardwareModules != 1 {
		return fmt.Errorf("%w: want exactly one hardware-module identifier", ErrBadIdentifiers)
	}
	return nil
}

// createAuthz persists one pending authorization for ident plus its
// device-attest-01 challenge. The thumbprint argument is the account key's
// RFC 7638 thumbprint.
func (s *ACME) createAuthz(
	ctx context.Context, order domain.Order, ident domain.Identifier, thumbprint string,
) (domain.Authorization, domain.Challenge, error) {
	authzID, err := rnd.Token()
	if err != nil {
		return domain.Authorization{}, domain.Challenge{}, err
	}
	token, err := rnd.Token()
	if err != nil {
		return domain.Authorization{}, domain.Challenge{}, err
	}
	chalID, err := rnd.Token()
	if err != nil {
		return domain.Authorization{}, domain.Challenge{}, err
	}

	authz := domain.Authorization{
		ID:         authzID,
		OrderID:    order.ID,
		Identifier: ident,
		Status:     domain.AuthzPending,
		ExpiresAt:  order.ExpiresAt,
	}
	if err := s.Authzs.Create(ctx, authz); err != nil {
		return domain.Authorization{}, domain.Challenge{}, err
	}
	ch := domain.Challenge{
		ID:      chalID,
		AuthzID: authz.ID,
		Type:    domain.ChallengeDeviceAttest01,
		Token:   token,
		// The key authorization doubles as the attestation nonce
		// (attToBeSigned): token ‖ account-key thumbprint (RFC 8555 §8.1,
		// PLAN.md §2).
		KeyAuthorization: token + "." + thumbprint,
		Status:           domain.ChallengePending,
	}
	if err := s.Challenges.Create(ctx, ch); err != nil {
		return domain.Authorization{}, domain.Challenge{}, err
	}
	return authz, ch, nil
}

// Order fetches an order for the given account.
func (s *ACME) Order(
	ctx context.Context, orderID string, acc domain.Account,
) (domain.Order, []domain.Authorization, error) {
	order, err := s.Orders.Get(ctx, orderID)
	if err != nil {
		return domain.Order{}, nil, err
	}
	if order.AccountID != acc.ID {
		return domain.Order{}, nil, port.NotFoundError{Entity: "order"}
	}
	authzs, err := s.Authzs.ListByOrder(ctx, orderID)
	if err != nil {
		return domain.Order{}, nil, err
	}
	return order, authzs, nil
}

// Authz fetches an authorization (with its challenge) for the given account.
func (s *ACME) Authz(
	ctx context.Context, authzID string, acc domain.Account,
) (domain.Authorization, domain.Challenge, error) {
	authz, err := s.Authzs.Get(ctx, authzID)
	if err != nil {
		return domain.Authorization{}, domain.Challenge{}, err
	}
	order, err := s.Orders.Get(ctx, authz.OrderID)
	if err != nil {
		return domain.Authorization{}, domain.Challenge{}, err
	}
	if order.AccountID != acc.ID {
		return domain.Authorization{}, domain.Challenge{}, port.NotFoundError{Entity: "authorization"}
	}
	ch, err := s.Challenges.GetByAuthz(ctx, authzID)
	if err != nil {
		return domain.Authorization{}, domain.Challenge{}, err
	}
	return authz, ch, nil
}

// Challenge fetches a challenge and checks it belongs to the account.
func (s *ACME) Challenge(
	ctx context.Context, chalID string, acc domain.Account,
) (domain.Challenge, domain.Authorization, error) {
	ch, err := s.Challenges.Get(ctx, chalID)
	if err != nil {
		return domain.Challenge{}, domain.Authorization{}, err
	}
	authz, err := s.Authzs.Get(ctx, ch.AuthzID)
	if err != nil {
		return domain.Challenge{}, domain.Authorization{}, err
	}
	order, err := s.Orders.Get(ctx, authz.OrderID)
	if err != nil {
		return domain.Challenge{}, domain.Authorization{}, err
	}
	if order.AccountID != acc.ID {
		return domain.Challenge{}, domain.Authorization{}, port.NotFoundError{Entity: "challenge"}
	}
	return ch, authz, nil
}

// Deactivate is the client-initiated account deactivation (RFC 8555 §7.3.6).
// Terminal: the JWS prologue rejects every later request from the account,
// and a new enrollment needs a fresh EAB (docs/ATTESTATION.md §5).
func (s *ACME) Deactivate(ctx context.Context, acc domain.Account) (domain.Account, error) {
	if !acc.Active() {
		return acc, nil
	}
	if err := s.Accounts.UpdateStatus(ctx, acc.ID, domain.AccountDeactivated); err != nil {
		return domain.Account{}, err
	}
	acc.Status = domain.AccountDeactivated
	return acc, nil
}
