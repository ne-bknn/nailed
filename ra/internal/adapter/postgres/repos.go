package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/rnd"
)

// Repos bundles all pgx-backed repo implementations over one pool.
type Repos struct {
	Nonces        NonceRepo
	EABs          EABRepo
	Accounts      AccountRepo
	Orders        OrderRepo
	Authzs        AuthzRepo
	Challenges    ChallengeRepo
	Certificates  CertificateRepo
	Devices       DeviceRepo
	Registrations TPMRegistrationRepo
}

// NewRepos wires every repo onto the pool.
func NewRepos(pool *pgxpool.Pool) *Repos {
	return &Repos{
		Nonces:        NonceRepo{pool},
		EABs:          EABRepo{pool},
		Accounts:      AccountRepo{pool},
		Orders:        OrderRepo{pool},
		Authzs:        AuthzRepo{pool},
		Challenges:    ChallengeRepo{pool},
		Certificates:  CertificateRepo{pool},
		Devices:       DeviceRepo{pool},
		Registrations: TPMRegistrationRepo{pool},
	}
}

// NonceRepo implements port.NonceRepo on acme_nonces: a nonce is a row and
// consuming it deletes the row.
type NonceRepo struct{ pool *pgxpool.Pool }

// Issue inserts a fresh 128-bit nonce, pruning expired rows first so the
// table stays bounded without a sweeper.
func (r NonceRepo) Issue(ctx context.Context, expiresAt time.Time) (domain.Nonce, error) {
	value, err := rnd.Token()
	if err != nil {
		return domain.Nonce{}, err
	}
	// Opportunistically shed expired nonces; the table stays small.
	if _, err := r.pool.Exec(ctx, `DELETE FROM acme_nonces WHERE expires_at < now()`); err != nil {
		return domain.Nonce{}, fmt.Errorf("nonce prune: %w", err)
	}
	if _, err := r.pool.Exec(ctx,
		`INSERT INTO acme_nonces (value, expires_at) VALUES ($1, $2)`, value, expiresAt); err != nil {
		return domain.Nonce{}, fmt.Errorf("nonce insert: %w", err)
	}
	return domain.Nonce{Value: value, ExpiresAt: expiresAt}, nil
}

// Consume deletes the nonce if still live; the row count is the single-use
// verdict, so no transaction is needed.
func (r NonceRepo) Consume(ctx context.Context, value string) (bool, error) {
	tag, err := r.pool.Exec(ctx,
		`DELETE FROM acme_nonces WHERE value = $1 AND expires_at > now()`, value)
	if err != nil {
		return false, fmt.Errorf("nonce consume: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// EABRepo implements port.EABRepo on eab_credentials.
type EABRepo struct{ pool *pgxpool.Pool }

// Create inserts the credential with the HMAC key stored raw (bytea).
func (r EABRepo) Create(ctx context.Context, cred domain.EABCredential) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO eab_credentials (key_id, hmac_key, subject, tier, expires_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		cred.KeyID, cred.HMACKey, cred.Subject, string(cred.Tier), cred.ExpiresAt)
	if err != nil {
		return fmt.Errorf("eab create: %w", err)
	}
	return nil
}

// Get returns the credential, consumed or not; spending it is Consume's job.
func (r EABRepo) Get(ctx context.Context, keyID string) (domain.EABCredential, error) {
	var cred domain.EABCredential
	var tier string
	err := r.pool.QueryRow(ctx,
		`SELECT key_id, hmac_key, subject, tier, expires_at, consumed_at
		 FROM eab_credentials WHERE key_id = $1`, keyID).
		Scan(&cred.KeyID, &cred.HMACKey, &cred.Subject, &tier, &cred.ExpiresAt, &cred.ConsumedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.EABCredential{}, port.NotFoundError{Entity: "eab credential"}
	}
	if err != nil {
		return domain.EABCredential{}, fmt.Errorf("eab get: %w", err)
	}
	cred.Tier = domain.Tier(tier)
	return cred, nil
}

// Consume sets consumed_at where unset and unexpired; the row count is the
// single-use verdict.
func (r EABRepo) Consume(ctx context.Context, keyID string) (bool, error) {
	tag, err := r.pool.Exec(ctx,
		`UPDATE eab_credentials SET consumed_at = now()
		 WHERE key_id = $1 AND consumed_at IS NULL AND expires_at > now()`, keyID)
	if err != nil {
		return false, fmt.Errorf("eab consume: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// AccountRepo implements port.AccountRepo on acme_accounts; the account key
// is stored as its JWK JSON.
type AccountRepo struct{ pool *pgxpool.Pool }

// Create inserts the account, marshaling the public key to a JWK.
func (r AccountRepo) Create(ctx context.Context, acc domain.Account) error {
	jwkJSON, err := (&jose.JSONWebKey{Key: acc.PublicKey}).MarshalJSON()
	if err != nil {
		return fmt.Errorf("account jwk marshal: %w", err)
	}
	_, err = r.pool.Exec(ctx,
		`INSERT INTO acme_accounts (id, jwk, thumbprint, subject, tier, status, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		acc.ID, jwkJSON, acc.Thumbprint, acc.Subject, string(acc.Tier), string(acc.Status), acc.CreatedAt)
	if err != nil {
		return fmt.Errorf("account create: %w", err)
	}
	return nil
}

// Get looks the account up by id.
func (r AccountRepo) Get(ctx context.Context, id string) (domain.Account, error) {
	return r.getBy(ctx, "id", id)
}

// GetByThumbprint looks the account up by its RFC 7638 thumbprint.
func (r AccountRepo) GetByThumbprint(ctx context.Context, thumbprint string) (domain.Account, error) {
	return r.getBy(ctx, "thumbprint", thumbprint)
}

func (r AccountRepo) getBy(ctx context.Context, col, val string) (domain.Account, error) {
	var acc domain.Account
	var jwkJSON []byte
	var tier, status string
	err := r.pool.QueryRow(ctx,
		`SELECT id, jwk, thumbprint, subject, tier, status, created_at
		 FROM acme_accounts WHERE `+col+` = $1`, val).
		Scan(&acc.ID, &jwkJSON, &acc.Thumbprint, &acc.Subject, &tier, &status, &acc.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Account{}, port.NotFoundError{Entity: "account"}
	}
	if err != nil {
		return domain.Account{}, fmt.Errorf("account get: %w", err)
	}
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(jwkJSON); err != nil {
		return domain.Account{}, fmt.Errorf("account jwk unmarshal: %w", err)
	}
	acc.PublicKey = jwk.Key
	acc.Tier = domain.Tier(tier)
	acc.Status = domain.AccountStatus(status)
	return acc, nil
}

// OrderRepo implements port.OrderRepo on acme_orders; identifiers are a
// JSONB column and serial is NULL until issuance.
type OrderRepo struct{ pool *pgxpool.Pool }

// Create inserts the order.
func (r OrderRepo) Create(ctx context.Context, o domain.Order) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO acme_orders (id, account_id, identifiers, state, csr, serial, expires_at, created_at)
		 VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8)`,
		o.ID, o.AccountID, o.Identifiers, string(o.State), o.CSR, o.Serial, o.ExpiresAt, o.CreatedAt)
	if err != nil {
		return fmt.Errorf("order create: %w", err)
	}
	return nil
}

// Get reads the order; a NULL serial maps to "".
func (r OrderRepo) Get(ctx context.Context, id string) (domain.Order, error) {
	var o domain.Order
	var state string
	var serial *string
	err := r.pool.QueryRow(ctx,
		`SELECT id, account_id, identifiers, state, csr, serial, expires_at, created_at
		 FROM acme_orders WHERE id = $1`, id).
		Scan(&o.ID, &o.AccountID, &o.Identifiers, &state, &o.CSR, &serial, &o.ExpiresAt, &o.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Order{}, port.NotFoundError{Entity: "order"}
	}
	if err != nil {
		return domain.Order{}, fmt.Errorf("order get: %w", err)
	}
	o.State = domain.OrderState(state)
	if serial != nil {
		o.Serial = *serial
	}
	return o, nil
}

// Update writes state, CSR and serial; NotFoundError if no row matched.
func (r OrderRepo) Update(ctx context.Context, o domain.Order) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE acme_orders SET state = $2, csr = $3, serial = NULLIF($4, '') WHERE id = $1`,
		o.ID, string(o.State), o.CSR, o.Serial)
	if err != nil {
		return fmt.Errorf("order update: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return port.NotFoundError{Entity: "order"}
	}
	return nil
}

// AuthzRepo implements port.AuthzRepo on acme_authorizations.
type AuthzRepo struct{ pool *pgxpool.Pool }

// Create inserts the authorization; the identifier is a JSONB column.
func (r AuthzRepo) Create(ctx context.Context, a domain.Authorization) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO acme_authorizations (id, order_id, identifier, status, expires_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		a.ID, a.OrderID, a.Identifier, string(a.Status), a.ExpiresAt)
	if err != nil {
		return fmt.Errorf("authz create: %w", err)
	}
	return nil
}

// Get reads the authorization by id.
func (r AuthzRepo) Get(ctx context.Context, id string) (domain.Authorization, error) {
	row := r.pool.QueryRow(ctx,
		`SELECT id, order_id, identifier, status, expires_at, attested_pub, COALESCE(device_id, '')
		 FROM acme_authorizations WHERE id = $1`, id)
	return scanAuthz(row)
}

// ListByOrder reads the order's authorizations ordered by id.
func (r AuthzRepo) ListByOrder(ctx context.Context, orderID string) ([]domain.Authorization, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT id, order_id, identifier, status, expires_at, attested_pub, COALESCE(device_id, '')
		 FROM acme_authorizations WHERE order_id = $1 ORDER BY id`, orderID)
	if err != nil {
		return nil, fmt.Errorf("authz list: %w", err)
	}
	defer rows.Close()
	var out []domain.Authorization
	for rows.Next() {
		a, err := scanAuthz(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Update writes the status and the attestation outcome (attested key,
// device); NotFoundError if no row matched.
func (r AuthzRepo) Update(ctx context.Context, a domain.Authorization) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE acme_authorizations SET status = $2, attested_pub = $3, device_id = NULLIF($4, '')
		 WHERE id = $1`, a.ID, string(a.Status), a.AttestedPub, a.DeviceID)
	if err != nil {
		return fmt.Errorf("authz update: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return port.NotFoundError{Entity: "authorization"}
	}
	return nil
}

func scanAuthz(row pgx.Row) (domain.Authorization, error) {
	var a domain.Authorization
	var status string
	err := row.Scan(&a.ID, &a.OrderID, &a.Identifier, &status, &a.ExpiresAt, &a.AttestedPub, &a.DeviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Authorization{}, port.NotFoundError{Entity: "authorization"}
	}
	if err != nil {
		return domain.Authorization{}, fmt.Errorf("authz scan: %w", err)
	}
	a.Status = domain.AuthzStatus(status)
	return a, nil
}

// ChallengeRepo implements port.ChallengeRepo on acme_challenges.
type ChallengeRepo struct{ pool *pgxpool.Pool }

// Create inserts the challenge together with its key authorization.
func (r ChallengeRepo) Create(ctx context.Context, c domain.Challenge) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO acme_challenges (id, authz_id, type, token, key_authorization, status, validated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		c.ID, c.AuthzID, string(c.Type), c.Token, c.KeyAuthorization, string(c.Status), c.ValidatedAt)
	if err != nil {
		return fmt.Errorf("challenge create: %w", err)
	}
	return nil
}

// Get reads the challenge by id.
func (r ChallengeRepo) Get(ctx context.Context, id string) (domain.Challenge, error) {
	return r.getBy(ctx, "id", id)
}

// GetByAuthz reads the authorization's challenge (exactly one per
// authorization).
func (r ChallengeRepo) GetByAuthz(ctx context.Context, authzID string) (domain.Challenge, error) {
	return r.getBy(ctx, "authz_id", authzID)
}

func (r ChallengeRepo) getBy(ctx context.Context, col, val string) (domain.Challenge, error) {
	var c domain.Challenge
	var typ, status string
	err := r.pool.QueryRow(ctx,
		`SELECT id, authz_id, type, token, key_authorization, status, validated_at
		 FROM acme_challenges WHERE `+col+` = $1`, val).
		Scan(&c.ID, &c.AuthzID, &typ, &c.Token, &c.KeyAuthorization, &status, &c.ValidatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Challenge{}, port.NotFoundError{Entity: "challenge"}
	}
	if err != nil {
		return domain.Challenge{}, fmt.Errorf("challenge get: %w", err)
	}
	c.Type = domain.ChallengeType(typ)
	c.Status = domain.ChallengeStatus(status)
	return c, nil
}

// Update writes status and validated_at; NotFoundError if no row matched.
func (r ChallengeRepo) Update(ctx context.Context, c domain.Challenge) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE acme_challenges SET status = $2, validated_at = $3 WHERE id = $1`,
		c.ID, string(c.Status), c.ValidatedAt)
	if err != nil {
		return fmt.Errorf("challenge update: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return port.NotFoundError{Entity: "challenge"}
	}
	return nil
}

// CertificateRepo implements port.CertificateRepo on certificates; device_id
// stays NULL while Phase 1 issues without a Device.
type CertificateRepo struct{ pool *pgxpool.Pool }

// Create inserts the index record; an empty DeviceID is stored as NULL.
func (r CertificateRepo) Create(ctx context.Context, c domain.Certificate) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO certificates
		   (serial, subject, tier, policy_oid, device_id, not_after, status, revoked_at, revocation_reason)
		 VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, $7, $8, $9)`,
		c.Serial, c.Subject, string(c.Tier), c.PolicyOID, c.DeviceID, c.NotAfter,
		string(c.Status), c.RevokedAt, c.RevocationReason)
	if err != nil {
		return fmt.Errorf("certificate create: %w", err)
	}
	return nil
}

// Get reads the record by serial; a NULL device_id maps to "".
func (r CertificateRepo) Get(ctx context.Context, serial string) (domain.Certificate, error) {
	var c domain.Certificate
	var tier, status string
	var deviceID *string
	err := r.pool.QueryRow(ctx,
		`SELECT serial, subject, tier, policy_oid, device_id, not_after, status, revoked_at, revocation_reason
		 FROM certificates WHERE serial = $1`, serial).
		Scan(&c.Serial, &c.Subject, &tier, &c.PolicyOID, &deviceID, &c.NotAfter,
			&status, &c.RevokedAt, &c.RevocationReason)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Certificate{}, port.NotFoundError{Entity: "certificate"}
	}
	if err != nil {
		return domain.Certificate{}, fmt.Errorf("certificate get: %w", err)
	}
	if deviceID != nil {
		c.DeviceID = *deviceID
	}
	c.Tier = domain.Tier(tier)
	c.Status = domain.CertStatus(status)
	return c, nil
}
