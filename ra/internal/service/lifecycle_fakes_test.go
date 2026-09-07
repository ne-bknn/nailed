package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// In-memory fakes for the lifecycle services and a throwaway CA that can
// sign leaves and CRLs. Test-only; nothing here is a real adapter.

// testCA is a self-signed issuing CA.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lifecycle test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

// leaf issues a certificate with the given serial and validity.
func (ca *testCA) leaf(t *testing.T, serial int64, notBefore, notAfter time.Time) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

// crl signs a CRL listing the serials.
func (ca *testCA) crl(t *testing.T, number int64, thisUpdate time.Time, serials ...int64) []byte {
	t.Helper()
	entries := make([]x509.RevocationListEntry, 0, len(serials))
	for _, s := range serials {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: thisUpdate})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                thisUpdate,
		NextUpdate:                thisUpdate.Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// fakeCertRepo is port.CertificateRepo over a map, keyed by serial.
type fakeCertRepo struct {
	mu    sync.Mutex
	certs map[string]domain.Certificate
}

func newFakeCertRepo(certs ...domain.Certificate) *fakeCertRepo {
	r := &fakeCertRepo{certs: map[string]domain.Certificate{}}
	for i := range certs {
		r.certs[certs[i].Serial] = certs[i]
	}
	return r
}

func (r *fakeCertRepo) Create(_ context.Context, c domain.Certificate) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.certs[c.Serial]; dup {
		return errors.New("duplicate serial")
	}
	r.certs[c.Serial] = c
	return nil
}

func (r *fakeCertRepo) Get(_ context.Context, serial string) (domain.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.certs[serial]
	if !ok {
		return domain.Certificate{}, port.NotFoundError{Entity: "certificate"}
	}
	return c, nil
}

func (r *fakeCertRepo) GetByARICertID(_ context.Context, id string) (domain.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for serial := range r.certs {
		if r.certs[serial].ARICertID == id {
			return r.certs[serial], nil
		}
	}
	return domain.Certificate{}, port.NotFoundError{Entity: "certificate"}
}

func (r *fakeCertRepo) list(pred func(*domain.Certificate) bool) []domain.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.Certificate
	for serial := range r.certs {
		c := r.certs[serial]
		if pred(&c) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Serial < out[j].Serial })
	return out
}

func (r *fakeCertRepo) ListBySubject(_ context.Context, subject string) ([]domain.Certificate, error) {
	return r.list(func(c *domain.Certificate) bool { return c.Subject == subject }), nil
}

func (r *fakeCertRepo) ListByDevice(_ context.Context, deviceID string) ([]domain.Certificate, error) {
	return r.list(func(c *domain.Certificate) bool { return c.DeviceID == deviceID }), nil
}

func (r *fakeCertRepo) ListByAccount(_ context.Context, accountID string) ([]domain.Certificate, error) {
	return r.list(func(c *domain.Certificate) bool { return c.AccountID == accountID }), nil
}

func (r *fakeCertRepo) MarkRevoked(
	_ context.Context, serial string, at time.Time, code domain.CRLReason, reason string,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.certs[serial]
	if !ok {
		return port.NotFoundError{Entity: "certificate"}
	}
	c.Status = domain.CertRevoked
	c.RevokedAt = &at
	c.ReasonCode = code
	c.RevocationReason = reason
	r.certs[serial] = c
	return nil
}

// fakeAccountRepo is port.AccountRepo over a map.
type fakeAccountRepo struct {
	mu       sync.Mutex
	accounts map[string]domain.Account
}

func newFakeAccountRepo(accs ...domain.Account) *fakeAccountRepo {
	r := &fakeAccountRepo{accounts: map[string]domain.Account{}}
	for _, a := range accs {
		r.accounts[a.ID] = a
	}
	return r
}

func (r *fakeAccountRepo) Create(_ context.Context, acc domain.Account) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accounts[acc.ID] = acc
	return nil
}

func (r *fakeAccountRepo) Get(_ context.Context, id string) (domain.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return domain.Account{}, port.NotFoundError{Entity: "account"}
	}
	return a, nil
}

func (r *fakeAccountRepo) GetByThumbprint(_ context.Context, tp string) (domain.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.accounts {
		if a.Thumbprint == tp {
			return a, nil
		}
	}
	return domain.Account{}, port.NotFoundError{Entity: "account"}
}

func (r *fakeAccountRepo) UpdateStatus(_ context.Context, id string, status domain.AccountStatus) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return port.NotFoundError{Entity: "account"}
	}
	a.Status = status
	r.accounts[id] = a
	return nil
}

// fakeCA is port.CAGateway with scripted Revoke and CRL answers.
type fakeCA struct {
	mu        sync.Mutex
	revoked   []string
	revokeErr error
	revokedAt time.Time
	crlDER    []byte
	crlErr    error
	fetches   int
}

func (*fakeCA) Sign(context.Context, port.SignRequest) (port.IssuedCert, error) {
	return port.IssuedCert{}, errors.New("fakeCA: sign not supported")
}

func (*fakeCA) Certificate(context.Context, string) ([]byte, error) {
	return nil, errors.New("fakeCA: certificate not supported")
}

func (*fakeCA) CAChain(context.Context) ([]byte, error) {
	return nil, errors.New("fakeCA: ca chain not supported")
}

func (c *fakeCA) Revoke(_ context.Context, serial string) (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revokeErr != nil {
		return time.Time{}, c.revokeErr
	}
	c.revoked = append(c.revoked, serial)
	return c.revokedAt, nil
}

func (c *fakeCA) CRL(context.Context) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetches++
	if c.crlErr != nil {
		return nil, c.crlErr
	}
	return c.crlDER, nil
}

func (c *fakeCA) set(der []byte, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.crlDER, c.crlErr = der, err
}

func (c *fakeCA) revokedSerials() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.revoked...)
}

// fakeDeviceOwners answers DeviceOwner from a map.
type fakeDeviceOwners map[string]string

func (m fakeDeviceOwners) DeviceOwner(_ context.Context, deviceID string) (string, error) {
	owner, ok := m[deviceID]
	if !ok {
		return "", port.NotFoundError{Entity: "device"}
	}
	return owner, nil
}
