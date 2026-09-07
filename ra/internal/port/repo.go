package port

import (
	"context"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// Repos are defined by what the services need, implemented by adapter/postgres
// (PLAN.md §4). All single-use semantics (nonce, EAB) are enforced atomically
// at the repo, not by check-then-act in services.

// NonceRepo issues and consumes ACME anti-replay nonces (RFC 8555 §6.5).
type NonceRepo interface {
	// Issue stores and returns a fresh nonce.
	Issue(ctx context.Context, expiresAt time.Time) (domain.Nonce, error)
	// Consume atomically spends the nonce; false if unknown, spent or expired.
	Consume(ctx context.Context, value string) (bool, error)
}

// EABRepo stores the SSO→ACME bridge credentials (PLAN.md §6).
type EABRepo interface {
	// Create stores a freshly minted credential; KeyID must be unique.
	Create(ctx context.Context, cred domain.EABCredential) error
	// Get returns the credential without consuming it (MAC check first).
	Get(ctx context.Context, keyID string) (domain.EABCredential, error)
	// Consume atomically spends the credential; false if already consumed or
	// expired. (UPDATE ... WHERE consumed_at IS NULL.)
	Consume(ctx context.Context, keyID string) (bool, error)
}

// AccountRepo stores ACME accounts. The JWK is persisted verbatim.
type AccountRepo interface {
	// Create stores a new account; both ID and Thumbprint must be unique.
	Create(ctx context.Context, acc domain.Account) error
	// Get resolves the account id carried in the kid URL.
	Get(ctx context.Context, id string) (domain.Account, error)
	// GetByThumbprint resolves the RFC 7638 thumbprint to an account, for
	// deduplicating newAccount on the same key.
	GetByThumbprint(ctx context.Context, thumbprint string) (domain.Account, error)
	// UpdateStatus persists a status change (deactivation by the client,
	// RFC 8555 §7.3.6; revocation by the RA); NotFoundError if unknown.
	UpdateStatus(ctx context.Context, id string, status domain.AccountStatus) error
}

// OrderRepo stores ACME orders.
type OrderRepo interface {
	// Create stores a pending order.
	Create(ctx context.Context, o domain.Order) error
	// Get returns the order by id regardless of owner; the service checks the
	// account binding.
	Get(ctx context.Context, id string) (domain.Order, error)
	// Update persists the mutable columns (state, CSR, serial) of an existing
	// order; NotFoundError if it does not exist.
	Update(ctx context.Context, o domain.Order) error
}

// AuthzRepo stores ACME authorizations.
type AuthzRepo interface {
	// Create stores a pending authorization for an existing order.
	Create(ctx context.Context, a domain.Authorization) error
	// Get returns the authorization by id regardless of owner.
	Get(ctx context.Context, id string) (domain.Authorization, error)
	// ListByOrder returns every authorization of the order, in a stable order.
	ListByOrder(ctx context.Context, orderID string) ([]domain.Authorization, error)
	// Update persists the status of an existing authorization; NotFoundError
	// if it does not exist.
	Update(ctx context.Context, a domain.Authorization) error
}

// ChallengeRepo stores device-attest-01 challenges.
type ChallengeRepo interface {
	// Create stores a pending challenge for an existing authorization.
	Create(ctx context.Context, c domain.Challenge) error
	// Get returns the challenge by id regardless of owner.
	Get(ctx context.Context, id string) (domain.Challenge, error)
	// GetByAuthz returns the authorization's single challenge.
	GetByAuthz(ctx context.Context, authzID string) (domain.Challenge, error)
	// Update persists status and validation time of an existing challenge;
	// NotFoundError if it does not exist.
	Update(ctx context.Context, c domain.Challenge) error
}

// CertificateRepo is the issued-cert index (PLAN.md §6); OpenBao holds the
// bytes.
type CertificateRepo interface {
	// Create records an issued certificate; Serial must be unique.
	Create(ctx context.Context, c domain.Certificate) error
	// Get returns the index record by the CA-formatted serial.
	Get(ctx context.Context, serial string) (domain.Certificate, error)
	// GetByARICertID returns the record by its RFC 9773 identifier.
	GetByARICertID(ctx context.Context, id string) (domain.Certificate, error)
	// ListBySubject returns the subject's certificates, newest first.
	ListBySubject(ctx context.Context, subject string) ([]domain.Certificate, error)
	// ListByDevice returns every certificate bound to the device.
	ListByDevice(ctx context.Context, deviceID string) ([]domain.Certificate, error)
	// ListByAccount returns every certificate issued to the ACME account.
	ListByAccount(ctx context.Context, accountID string) ([]domain.Certificate, error)
	// MarkRevoked records a revocation on the index row; NotFoundError if
	// the serial is unknown.
	MarkRevoked(ctx context.Context, serial string, at time.Time, code domain.CRLReason, reason string) error
}

// NotFoundError is returned by repos when the row does not exist. Defined here
// (not domain) because it is a persistence concern.
type NotFoundError struct{ Entity string }

// Error names the missing entity ("order not found").
func (e NotFoundError) Error() string { return e.Entity + " not found" }
