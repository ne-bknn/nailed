package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// DeviceRepo implements port.DeviceRepo on devices, keyed by the
// hardware-module serial (migration 0003).
type DeviceRepo struct{ pool *pgxpool.Pool }

// deviceColumns is the SELECT list scanDevice expects.
const deviceColumns = `id, owner_subject, platform, attestation_format, COALESCE(serial, ''),
	ak_pub, ek_pub, ek_cert, attested_pub, COALESCE(app_attest_key_id, ''),
	proofing_state, created_at, updated_at`

// Upsert inserts the device or updates the row registered under the same
// serial. The existing id is kept; a change of owner resets proofing_state
// to none, since verification was bound to the previous human.
func (r DeviceRepo) Upsert(ctx context.Context, d domain.Device) (domain.Device, error) {
	if d.Serial == "" {
		return domain.Device{}, errors.New("device upsert: empty serial")
	}
	row := r.pool.QueryRow(ctx,
		`INSERT INTO devices
		   (id, owner_subject, platform, attestation_format, serial, ak_pub, ek_pub, ek_cert,
		    attested_pub, app_attest_key_id, proofing_state, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, ''), 'none', now(), now())
		 ON CONFLICT (serial) DO UPDATE SET
		   owner_subject      = EXCLUDED.owner_subject,
		   platform           = EXCLUDED.platform,
		   attestation_format = EXCLUDED.attestation_format,
		   ak_pub             = EXCLUDED.ak_pub,
		   ek_pub             = EXCLUDED.ek_pub,
		   ek_cert            = EXCLUDED.ek_cert,
		   attested_pub       = EXCLUDED.attested_pub,
		   app_attest_key_id  = EXCLUDED.app_attest_key_id,
		   proofing_state     = CASE WHEN devices.owner_subject = EXCLUDED.owner_subject
		                             THEN devices.proofing_state ELSE 'none' END,
		   updated_at         = now()
		 RETURNING `+deviceColumns,
		d.ID, d.OwnerSubject, string(d.Platform), string(d.AttestationFormat), d.Serial,
		d.AKPub, d.EKPub, d.EKCert, d.AttestedPub, d.AppAttestKeyID)
	stored, err := scanDevice(row)
	if err != nil {
		return domain.Device{}, fmt.Errorf("device upsert: %w", err)
	}
	return stored, nil
}

// Get reads the device by id.
func (r DeviceRepo) Get(ctx context.Context, id string) (domain.Device, error) {
	return r.getBy(ctx, "id", id)
}

// GetBySerial reads the device by hardware-module serial.
func (r DeviceRepo) GetBySerial(ctx context.Context, serial string) (domain.Device, error) {
	return r.getBy(ctx, "serial", serial)
}

func (r DeviceRepo) getBy(ctx context.Context, col, val string) (domain.Device, error) {
	row := r.pool.QueryRow(ctx, `SELECT `+deviceColumns+` FROM devices WHERE `+col+` = $1`, val)
	d, err := scanDevice(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Device{}, port.NotFoundError{Entity: "device"}
	}
	if err != nil {
		return domain.Device{}, fmt.Errorf("device get: %w", err)
	}
	return d, nil
}

func scanDevice(row pgx.Row) (domain.Device, error) {
	var d domain.Device
	var platform, format, proofing string
	err := row.Scan(&d.ID, &d.OwnerSubject, &platform, &format, &d.Serial,
		&d.AKPub, &d.EKPub, &d.EKCert, &d.AttestedPub, &d.AppAttestKeyID,
		&proofing, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return domain.Device{}, err
	}
	d.Platform = domain.Platform(platform)
	d.AttestationFormat = domain.AttestationFormat(format)
	d.ProofingState = domain.ProofingState(proofing)
	return d, nil
}

// TPMRegistrationRepo implements port.TPMRegistrationRepo on
// tpm_registrations.
type TPMRegistrationRepo struct{ pool *pgxpool.Pool }

// Create inserts the pending registration.
func (r TPMRegistrationRepo) Create(ctx context.Context, reg domain.TPMRegistration) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO tpm_registrations
		   (id, subject, platform, ek_cert, ak_pub, secret_hash, expires_at, activated_at, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		reg.ID, reg.Subject, string(reg.Platform), reg.EKCert, reg.AKPub, reg.SecretHash,
		reg.ExpiresAt, reg.ActivatedAt, reg.CreatedAt)
	if err != nil {
		return fmt.Errorf("registration create: %w", err)
	}
	return nil
}

// Get reads the registration by id.
func (r TPMRegistrationRepo) Get(ctx context.Context, id string) (domain.TPMRegistration, error) {
	var reg domain.TPMRegistration
	var platform string
	err := r.pool.QueryRow(ctx,
		`SELECT id, subject, platform, ek_cert, ak_pub, secret_hash, expires_at, activated_at, created_at
		 FROM tpm_registrations WHERE id = $1`, id).
		Scan(&reg.ID, &reg.Subject, &platform, &reg.EKCert, &reg.AKPub, &reg.SecretHash,
			&reg.ExpiresAt, &reg.ActivatedAt, &reg.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.TPMRegistration{}, port.NotFoundError{Entity: "registration"}
	}
	if err != nil {
		return domain.TPMRegistration{}, fmt.Errorf("registration get: %w", err)
	}
	reg.Platform = domain.Platform(platform)
	return reg, nil
}

// Activate spends the registration; the row count is the single-use
// verdict.
func (r TPMRegistrationRepo) Activate(ctx context.Context, id string, at time.Time) (bool, error) {
	tag, err := r.pool.Exec(ctx,
		`UPDATE tpm_registrations SET activated_at = $2
		 WHERE id = $1 AND activated_at IS NULL AND expires_at > $2`, id, at)
	if err != nil {
		return false, fmt.Errorf("registration activate: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
