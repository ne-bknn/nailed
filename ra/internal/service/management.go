package service

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/netip"
	"regexp"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// ManagementLinks binds attested devices before signing and retries certificate publication.
type ManagementLinks struct {
	Remote  port.Management
	Repo    port.ManagementRepo
	Devices port.DeviceRepo
}

var deviceCN = regexp.MustCompile(`^device-[a-z0-9_-]{1,100}$`)

// ErrVPNDisabled requires administrator action before certificate issuance.
var ErrVPNDisabled = errors.New("VPN person or device is disabled; ask a VPN administrator to enable access")

// CommonName requires a registered, owned, enabled device and a stable central assignment.
func (s *ManagementLinks) CommonName(ctx context.Context, acc domain.Account, deviceID string) (string, error) {
	if deviceID == "" {
		return "", errors.New("management integration requires a registered attested device")
	}
	d, err := s.Devices.Get(ctx, deviceID)
	if err != nil {
		return "", err
	}
	if d.OwnerSubject != acc.Subject {
		return "", errors.New("device belongs to another subject")
	}
	m, err := s.Remote.Register(ctx, d)
	if err != nil {
		return "", err
	}
	ip, err := netip.ParseAddr(m.VPNIP)
	if err != nil || !ip.Is4() || m.ID == "" || m.RADeviceID != d.ID || !deviceCN.MatchString(m.CN) {
		return "", errors.New("management returned an invalid device assignment")
	}
	if !m.Enabled || !m.OwnerEnabled {
		return "", ErrVPNDisabled
	}
	if err := s.Repo.BindDevice(ctx, d, m); err != nil {
		return "", err
	}
	return m.CN, nil
}

// checkIssuedIdentity catches a CA role that ignores the assigned device CN.
func checkIssuedIdentity(certPEM []byte, cn string) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("CA returned invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if cert.Subject.CommonName != cn {
		return errors.New("CA returned a certificate with an unexpected CN")
	}
	return nil
}

// Publish records a durable certificate state centrally; failures leave it pending.
func (s *ManagementLinks) Publish(ctx context.Context, c domain.Certificate) error {
	if len(c.ManagementPEM) == 0 {
		return nil
	}
	if err := s.Remote.Publish(ctx, c); err != nil {
		return err
	}
	return s.Repo.MarkSynced(ctx, c.Serial, c.Status)
}

// Sync retries all pending rows, continuing past individual failures.
func (s *ManagementLinks) Sync(ctx context.Context) {
	pending, err := s.Repo.Pending(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "load pending management publications", "err", err)
		return
	}
	for i := range pending {
		c := &pending[i]
		if ctx.Err() != nil {
			return
		}
		if err := s.Publish(ctx, *c); err != nil {
			slog.WarnContext(ctx, "certificate publication pending",
				"serial", c.Serial, "device", c.DeviceID, "err", err)
		}
	}
}

// Run retries immediately after restart and once per minute thereafter.
func (s *ManagementLinks) Run(ctx context.Context) error {
	s.Sync(ctx)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			s.Sync(ctx)
		}
	}
}
