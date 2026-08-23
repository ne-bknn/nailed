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
	Create(ctx context.Context, cred domain.EABCredential) error
	// Get returns the credential without consuming it (MAC check first).
	Get(ctx context.Context, keyID string) (domain.EABCredential, error)
	// Consume atomically spends the credential; false if already consumed or
	// expired. (UPDATE ... WHERE consumed_at IS NULL.)
	Consume(ctx context.Context, keyID string) (bool, error)
}

// AccountRepo stores ACME accounts. The JWK is persisted verbatim.
type AccountRepo interface {
	Create(ctx context.Context, acc domain.Account) error
	Get(ctx context.Context, id string) (domain.Account, error)
	// GetByThumbprint resolves the RFC 7638 thumbprint to an account, for
	// deduplicating newAccount on the same key.
	GetByThumbprint(ctx context.Context, thumbprint string) (domain.Account, error)
}

// OrderRepo stores ACME orders.
type OrderRepo interface {
	Create(ctx context.Context, o domain.Order) error
	Get(ctx context.Context, id string) (domain.Order, error)
	Update(ctx context.Context, o domain.Order) error
}

// AuthzRepo stores ACME authorizations.
type AuthzRepo interface {
	Create(ctx context.Context, a domain.Authorization) error
	Get(ctx context.Context, id string) (domain.Authorization, error)
	ListByOrder(ctx context.Context, orderID string) ([]domain.Authorization, error)
	Update(ctx context.Context, a domain.Authorization) error
}

// ChallengeRepo stores device-attest-01 challenges.
type ChallengeRepo interface {
	Create(ctx context.Context, c domain.Challenge) error
	Get(ctx context.Context, id string) (domain.Challenge, error)
	GetByAuthz(ctx context.Context, authzID string) (domain.Challenge, error)
	Update(ctx context.Context, c domain.Challenge) error
}

// CertificateRepo is the issued-cert index (PLAN.md §6); OpenBao holds the
// bytes.
type CertificateRepo interface {
	Create(ctx context.Context, c domain.Certificate) error
	Get(ctx context.Context, serial string) (domain.Certificate, error)
}

// NotFoundError is returned by repos when the row does not exist. Defined here
// (not domain) because it is a persistence concern.
type NotFoundError struct{ Entity string }

func (e NotFoundError) Error() string { return e.Entity + " not found" }
