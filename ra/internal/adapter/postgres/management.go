package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// ManagementRepo records assignments and certificate publication progress.
type ManagementRepo struct{ Pool *pgxpool.Pool }

// BindIssuer pins legacy subject-only records to this installation's issuer.
// A later configuration change cannot reinterpret those identities.
func (r ManagementRepo) BindIssuer(ctx context.Context, issuer string) error {
	var existing string
	err := r.Pool.QueryRow(ctx, `INSERT INTO management_identity (issuer) VALUES ($1)
 ON CONFLICT (singleton) DO UPDATE SET issuer = management_identity.issuer RETURNING issuer`, issuer).Scan(&existing)
	if err != nil {
		return err
	}
	if existing != issuer {
		return errors.New("RA database is bound to another OIDC issuer; explicit identity migration required")
	}
	return nil
}

// BindDevice refuses silent reassignment, even if central state was lost or changed.
func (r ManagementRepo) BindDevice(ctx context.Context, d domain.Device, m port.ManagementDevice) error {
	var owner, cn, id, ip string
	err := r.Pool.QueryRow(ctx, `INSERT INTO management_devices
 (device_id,owner_subject,common_name,central_device_id,vpn_ip)
 VALUES ($1,$2,$3,$4,$5) ON CONFLICT (device_id) DO UPDATE SET device_id = management_devices.device_id
 RETURNING owner_subject,common_name,central_device_id,vpn_ip`, d.ID, d.OwnerSubject, m.CN, m.ID, m.VPNIP).
		Scan(&owner, &cn, &id, &ip)
	if err != nil {
		return err
	}
	if owner != d.OwnerSubject || cn != m.CN || id != m.ID || ip != m.VPNIP {
		return errors.New("central device assignment changed; explicit identity migration required")
	}
	return nil
}

// Pending returns locally durable certificate states not yet acknowledged centrally.
func (r ManagementRepo) Pending(ctx context.Context) ([]domain.Certificate, error) {
	rows, err := r.Pool.Query(ctx, `SELECT serial,device_id,management_pem,status FROM certificates
 WHERE management_pem IS NOT NULL AND management_synced_status IS DISTINCT FROM status ORDER BY issued_at,serial`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Certificate
	for rows.Next() {
		var c domain.Certificate
		if err := rows.Scan(&c.Serial, &c.DeviceID, &c.ManagementPEM, &c.Status); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// MarkSynced only acknowledges the sent state; concurrent revocation stays pending.
func (r ManagementRepo) MarkSynced(ctx context.Context, serial string, status domain.CertStatus) error {
	_, err := r.Pool.Exec(ctx, `UPDATE certificates SET management_synced_status = $2
 WHERE serial = $1 AND status = $2`, serial, string(status))
	return err
}
