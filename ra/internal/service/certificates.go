package service

import (
	"context"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// Certificates is the read side of the certificate index for the portal
// ("my certificates", docs/ATTESTATION.md §5). Tiny, but it keeps the
// controller off the repo.
type Certificates struct {
	Certs port.CertificateRepo
}

// ForSubject lists the subject's certificates, newest first.
func (s *Certificates) ForSubject(ctx context.Context, subject string) ([]domain.Certificate, error) {
	return s.Certs.ListBySubject(ctx, subject)
}
