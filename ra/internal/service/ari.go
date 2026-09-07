package service

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/ari"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// RenewalWindow is an RFC 9773 suggested window plus the poll hint.
type RenewalWindow struct {
	Start time.Time
	End   time.Time
	// RetryAfter is how long the client should wait before asking again:
	// half the window, clamped to [1h, 6h] — frequent enough that a client
	// polling from window start never misses the end, rare enough to be no
	// load. A revoked certificate's 1s window clamps to 1h; clients renew
	// immediately in that case anyway.
	RetryAfter time.Duration
}

// RenewalInfo serves ACME Renewal Information (RFC 9773) from the
// certificate index (docs/ATTESTATION.md §5).
type RenewalInfo struct {
	Certs port.CertificateRepo
	Now   func() time.Time
}

// Renewal window parameters (docs/ATTESTATION.md §5):
//
//	start = notAfter − max(validity/3, 4h)
//	end   = notAfter − max(validity/6, 1h)
//
// clamped into the validity period. The floors keep short-lived
// certificates from renewing in a sliver too narrow to be practical.
const (
	renewStartFraction = 3
	renewEndFraction   = 6
	renewStartFloor    = 4 * time.Hour
	renewEndFloor      = time.Hour
	retryAfterFraction = 2
	retryAfterFloor    = time.Hour
	retryAfterCeiling  = 6 * time.Hour
	// The immediate (past) window handed out for revoked certificates
	// (RFC 9773 §4.3.2: renew now).
	immediateWindow = time.Second
)

// Window returns the suggested renewal window of the certificate with the
// given RFC 9773 identifier; port.NotFoundError when unknown.
func (s *RenewalInfo) Window(ctx context.Context, certID string) (RenewalWindow, error) {
	cert, err := s.Certs.GetByARICertID(ctx, certID)
	if err != nil {
		return RenewalWindow{}, err
	}
	return SuggestedWindow(cert.NotBefore, cert.NotAfter, s.Now(), cert.Status == domain.CertRevoked), nil
}

// SuggestedWindow is the pure window computation. A revoked certificate, or
// one with an empty validity, gets an immediate (past) window. Otherwise the
// result satisfies notBefore <= start < end <= notAfter; a validity too
// short for the floors (≤ 1h) falls back to the whole validity period.
func SuggestedWindow(notBefore, notAfter, now time.Time, revoked bool) RenewalWindow {
	if revoked || !notBefore.Before(notAfter) {
		return RenewalWindow{
			Start:      now.Add(-immediateWindow),
			End:        now,
			RetryAfter: retryAfter(immediateWindow),
		}
	}
	validity := notAfter.Sub(notBefore)
	start := notAfter.Add(-max(validity/renewStartFraction, renewStartFloor))
	end := notAfter.Add(-max(validity/renewEndFraction, renewEndFloor))
	if start.Before(notBefore) {
		start = notBefore
	}
	if !start.Before(end) {
		start, end = notBefore, notAfter
	}
	return RenewalWindow{Start: start, End: end, RetryAfter: retryAfter(end.Sub(start))}
}

func retryAfter(window time.Duration) time.Duration {
	return min(max(window/retryAfterFraction, retryAfterFloor), retryAfterCeiling)
}

// fillIssuedFields completes an index record from the issued certificate
// bytes: validity start and the ARI identifier, both only derivable from the
// certificate itself. NotAfter is taken from the certificate when the CA
// response did not carry it.
func fillIssuedFields(cert *domain.Certificate, certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("issued certificate: not a PEM CERTIFICATE")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("issued certificate: %w", err)
	}
	id, err := ari.FromCertificate(parsed)
	if err != nil {
		return fmt.Errorf("issued certificate: %w", err)
	}
	cert.NotBefore = parsed.NotBefore
	if cert.NotAfter.IsZero() {
		cert.NotAfter = parsed.NotAfter
	}
	cert.ARICertID = id
	return nil
}
