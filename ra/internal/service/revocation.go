package service

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/ari"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// DeviceOwnerLookup answers "who owns this device" for by-device revocation.
// The postgres CertificateRepo implements it; a DeviceRepo may later.
type DeviceOwnerLookup interface {
	DeviceOwner(ctx context.Context, deviceID string) (string, error)
}

// Revocation is the RevocationService (PLAN.md §4, docs/ATTESTATION.md §5):
// every path — ACME revokeCert by account or certificate key, portal
// self-revoke, by device — funnels into RevokeBySerial, which calls the CA
// and marks the index. Authorization is the caller-specific prelude.
type Revocation struct {
	Certs        port.CertificateRepo
	Accounts     port.AccountRepo
	DeviceOwners DeviceOwnerLookup
	CA           port.CAGateway
	Now          func() time.Time
	// OnRevoked runs after every successful revocation; the CRL service hooks
	// its refresh here so the CRLDP reflects the revocation promptly.
	OnRevoked  func()
	Management *ManagementLinks
}

// Sentinel errors; controllers map them to ACME problems / HTTP statuses.
var (
	// ErrAlreadyRevoked: the index already holds the certificate as revoked
	// (ACME alreadyRevoked, portal 409).
	ErrAlreadyRevoked = errors.New("certificate is already revoked")
	// ErrBadReason: the CRLReason is outside the client-allowed set
	// (ACME badRevocationReason, portal 400).
	ErrBadReason = errors.New("revocation reason not allowed")
	// ErrNotOwner: the certificate or device belongs to another account,
	// subject or device (ACME unauthorized, portal 403).
	ErrNotOwner = errors.New("not the owner of the certificate or device")
	// ErrBadCertificate: the presented certificate cannot be parsed or
	// identified (ACME malformed).
	ErrBadCertificate = errors.New("certificate cannot be parsed or identified")
)

// RevokeBySerial revokes an index certificate: reason check, CA revoke, index
// mark, OnRevoked; actor is recorded in the audit note. A CA that already
// holds the serial revoked (port.ErrAlreadyRevoked) still gets the index
// marked, so a half-applied earlier revocation converges.
func (s *Revocation) RevokeBySerial(
	ctx context.Context, serial string, code domain.CRLReason, actor string,
) (domain.Certificate, error) {
	if !code.Allowed() {
		return domain.Certificate{}, fmt.Errorf("%w: %s", ErrBadReason, code)
	}
	cert, err := s.Certs.Get(ctx, serial)
	if err != nil {
		return domain.Certificate{}, err
	}
	if cert.Status == domain.CertRevoked {
		return cert, ErrAlreadyRevoked
	}

	at, err := s.CA.Revoke(ctx, serial)
	if errors.Is(err, port.ErrAlreadyRevoked) {
		at = s.Now()
		err = nil
	}
	if err != nil {
		return domain.Certificate{}, fmt.Errorf("revoke %s at the CA: %w", serial, err)
	}
	if at.IsZero() {
		at = s.Now()
	}
	note := "revoked by " + actor
	if err := s.Certs.MarkRevoked(ctx, serial, at, code, note); err != nil {
		return domain.Certificate{}, err
	}
	if err := cert.Revoke(at, code, note); err != nil {
		return domain.Certificate{}, err
	}
	slog.InfoContext(ctx, "certificate revoked", "serial", serial, "reason", code.String(), "actor", actor)
	if s.OnRevoked != nil {
		s.OnRevoked()
	}
	if s.Management != nil {
		if err := s.Management.Publish(ctx, cert); err != nil {
			slog.WarnContext(ctx, "revoked certificate publication pending", "serial", cert.Serial, "err", err)
		}
	}
	return cert, nil
}

// RevokeForAccount is ACME revokeCert with kid authentication (RFC 8555
// §7.6): the certificate must be indexed as issued to acc.
func (s *Revocation) RevokeForAccount(
	ctx context.Context, acc domain.Account, certDER []byte, code domain.CRLReason,
) (domain.Certificate, error) {
	cert, err := s.lookupDER(ctx, certDER)
	if err != nil {
		return domain.Certificate{}, err
	}
	if cert.AccountID == "" || cert.AccountID != acc.ID {
		return domain.Certificate{}, fmt.Errorf("%w: certificate was not issued to account %s", ErrNotOwner, acc.ID)
	}
	return s.RevokeBySerial(ctx, cert.Serial, code, "account "+acc.ID)
}

// RevokeByCertKey is ACME revokeCert with jwk authentication (RFC 8555
// §7.6): the controller has verified the JWS under the certificate's own
// public key, which is authorization enough.
func (s *Revocation) RevokeByCertKey(
	ctx context.Context, certDER []byte, code domain.CRLReason,
) (domain.Certificate, error) {
	cert, err := s.lookupDER(ctx, certDER)
	if err != nil {
		return domain.Certificate{}, err
	}
	return s.RevokeBySerial(ctx, cert.Serial, code, "certificate key holder")
}

// RevokeBySubject is portal self-revoke: the certificate must belong to the
// SSO subject presenting the token.
func (s *Revocation) RevokeBySubject(
	ctx context.Context, subject, serial string, code domain.CRLReason,
) (domain.Certificate, error) {
	cert, err := s.Certs.Get(ctx, serial)
	if err != nil {
		return domain.Certificate{}, err
	}
	if cert.Subject != subject {
		return domain.Certificate{}, fmt.Errorf("%w: certificate belongs to another subject", ErrNotOwner)
	}
	return s.RevokeBySerial(ctx, serial, code, "subject "+subject)
}

// RevokeDevice is "lost laptop": the subject must own the device; every
// active certificate on it is revoked and the revoked serials returned. ACME
// accounts that only ever enrolled through this device are revoked too
// (docs/ATTESTATION.md §5) — their software account key lived on the same
// machine. Stops at the first CA failure, returning what was revoked so far.
func (s *Revocation) RevokeDevice(
	ctx context.Context, deviceID, subject string, code domain.CRLReason,
) ([]string, error) {
	if !code.Allowed() {
		return nil, fmt.Errorf("%w: %s", ErrBadReason, code)
	}
	owner, err := s.DeviceOwners.DeviceOwner(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if owner != subject {
		return nil, fmt.Errorf("%w: device belongs to another subject", ErrNotOwner)
	}
	certs, err := s.Certs.ListByDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}

	now := s.Now()
	revoked := make([]string, 0, len(certs))
	for i := range certs {
		c := &certs[i]
		if !c.Active(now) {
			continue
		}
		if _, err := s.RevokeBySerial(ctx, c.Serial, code, "device "+deviceID+" owner "+subject); err != nil {
			return revoked, err
		}
		revoked = append(revoked, c.Serial)
	}
	return revoked, s.revokeDeviceOnlyAccounts(ctx, deviceID, certs)
}

// revokeDeviceOnlyAccounts revokes every account whose certificates all sit
// on the device. Accounts with certificates elsewhere are left alone: the
// user still holds them on another machine.
func (s *Revocation) revokeDeviceOnlyAccounts(
	ctx context.Context, deviceID string, onDevice []domain.Certificate,
) error {
	seen := map[string]bool{}
	for i := range onDevice {
		accountID := onDevice[i].AccountID
		if accountID == "" || seen[accountID] {
			continue
		}
		seen[accountID] = true
		all, err := s.Certs.ListByAccount(ctx, accountID)
		if err != nil {
			return err
		}
		elsewhere := false
		for j := range all {
			elsewhere = elsewhere || all[j].DeviceID != deviceID
		}
		if elsewhere {
			continue
		}
		if err := s.Accounts.UpdateStatus(ctx, accountID, domain.AccountRevoked); err != nil {
			return err
		}
		slog.InfoContext(ctx, "account revoked with its only device", "account", accountID, "device", deviceID)
	}
	return nil
}

// lookupDER parses a presented certificate and resolves it in the index by
// its ARI identifier — derived from the bytes themselves, so a client cannot
// name a serial it does not hold the certificate of.
func (s *Revocation) lookupDER(ctx context.Context, certDER []byte) (domain.Certificate, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return domain.Certificate{}, fmt.Errorf("%w: %w", ErrBadCertificate, err)
	}
	id, err := ari.FromCertificate(cert)
	if err != nil {
		return domain.Certificate{}, fmt.Errorf("%w: %w", ErrBadCertificate, err)
	}
	return s.Certs.GetByARICertID(ctx, id)
}
