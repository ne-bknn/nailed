package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// Lifecycle (Phase 3) methods on the existing repo types: the certificate
// index queries behind revocation, ARI and "my certificates"
// (docs/ATTESTATION.md §5), plus account status changes.

// certColumns is the full certificates projection; scanCertificate reads it.
const certColumns = `serial, account_id, subject, tier, policy_oid, device_id,
	not_before, not_after, issued_at, ari_cert_id,
	status, revoked_at, revocation_reason_code, revocation_reason, management_pem`

// scanCertificate reads one certColumns row, mapping NULLs to zero values.
func scanCertificate(row pgx.Row) (domain.Certificate, error) {
	var c domain.Certificate
	var tier, status string
	var accountID, deviceID, ariCertID *string
	var notBefore *time.Time
	var reasonCode *int
	err := row.Scan(&c.Serial, &accountID, &c.Subject, &tier, &c.PolicyOID, &deviceID,
		&notBefore, &c.NotAfter, &c.IssuedAt, &ariCertID,
		&status, &c.RevokedAt, &reasonCode, &c.RevocationReason, &c.ManagementPEM)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Certificate{}, port.NotFoundError{Entity: "certificate"}
	}
	if err != nil {
		return domain.Certificate{}, fmt.Errorf("certificate scan: %w", err)
	}
	c.AccountID = derefString(accountID)
	c.DeviceID = derefString(deviceID)
	c.ARICertID = derefString(ariCertID)
	if notBefore != nil {
		c.NotBefore = *notBefore
	}
	if reasonCode != nil {
		c.ReasonCode = domain.CRLReason(*reasonCode)
	}
	c.Tier = domain.Tier(tier)
	c.Status = domain.CertStatus(status)
	return c, nil
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// nullTime maps the zero time to SQL NULL.
func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// nullReason maps the reason code to NULL while the certificate is active.
func nullReason(c domain.Certificate) *int {
	if c.Status != domain.CertRevoked {
		return nil
	}
	code := int(c.ReasonCode)
	return &code
}

// getBy reads one certificate by an indexed text column.
func (r CertificateRepo) getBy(ctx context.Context, col, val string) (domain.Certificate, error) {
	return scanCertificate(r.pool.QueryRow(ctx,
		`SELECT `+certColumns+` FROM certificates WHERE `+col+` = $1`, val))
}

// GetByARICertID resolves an RFC 9773 certificate identifier.
func (r CertificateRepo) GetByARICertID(ctx context.Context, id string) (domain.Certificate, error) {
	return r.getBy(ctx, "ari_cert_id", id)
}

// listBy reads every certificate matching an indexed text column, newest
// issuance first (a stable order for "my certificates").
func (r CertificateRepo) listBy(ctx context.Context, col, val string) ([]domain.Certificate, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT `+certColumns+` FROM certificates WHERE `+col+` = $1 ORDER BY issued_at DESC, serial`, val)
	if err != nil {
		return nil, fmt.Errorf("certificate list by %s: %w", col, err)
	}
	defer rows.Close()
	var out []domain.Certificate
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListBySubject returns the subject's certificates ("my certificates").
func (r CertificateRepo) ListBySubject(ctx context.Context, subject string) ([]domain.Certificate, error) {
	return r.listBy(ctx, "subject", subject)
}

// ListByDevice returns every certificate bound to the device.
func (r CertificateRepo) ListByDevice(ctx context.Context, deviceID string) ([]domain.Certificate, error) {
	return r.listBy(ctx, "device_id", deviceID)
}

// ListByAccount returns every certificate issued to the ACME account.
func (r CertificateRepo) ListByAccount(ctx context.Context, accountID string) ([]domain.Certificate, error) {
	return r.listBy(ctx, "account_id", accountID)
}

// MarkRevoked records the revocation on the index row; NotFoundError if no
// row matched. It does not check the prior status — the service does, and a
// second mark of an already-revoked row is harmless (same terminal state).
func (r CertificateRepo) MarkRevoked(
	ctx context.Context, serial string, at time.Time, code domain.CRLReason, reason string,
) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE certificates
		 SET status = $2, revoked_at = $3, revocation_reason_code = $4, revocation_reason = $5
		 WHERE serial = $1`,
		serial, string(domain.CertRevoked), at, int(code), reason)
	if err != nil {
		return fmt.Errorf("certificate mark revoked: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return port.NotFoundError{Entity: "certificate"}
	}
	return nil
}

// DeviceOwner returns the owner subject of a registered device, for
// by-device revocation authorization. It lives here rather than on a
// DeviceRepo because it is the only device fact the lifecycle needs.
func (r CertificateRepo) DeviceOwner(ctx context.Context, deviceID string) (string, error) {
	var owner string
	err := r.pool.QueryRow(ctx, `SELECT owner_subject FROM devices WHERE id = $1`, deviceID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", port.NotFoundError{Entity: "device"}
	}
	if err != nil {
		return "", fmt.Errorf("device owner: %w", err)
	}
	return owner, nil
}

// UpdateStatus writes the account status; NotFoundError if no row matched.
func (r AccountRepo) UpdateStatus(ctx context.Context, id string, status domain.AccountStatus) error {
	tag, err := r.pool.Exec(ctx, `UPDATE acme_accounts SET status = $2 WHERE id = $1`, id, string(status))
	if err != nil {
		return fmt.Errorf("account update status: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return port.NotFoundError{Entity: "account"}
	}
	return nil
}
