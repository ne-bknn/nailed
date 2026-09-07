package service_test

import (
	"context"
	"crypto/x509"
	"sync"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// Map-backed fakes of the ports the attestation and registration services
// use, so the property tests run without containers.

type fakeDevices struct {
	mu       sync.Mutex
	bySerial map[string]domain.Device
}

func newFakeDevices(seed ...domain.Device) *fakeDevices {
	f := &fakeDevices{bySerial: map[string]domain.Device{}}
	for i := range seed {
		f.bySerial[seed[i].Serial] = seed[i]
	}
	return f
}

func (f *fakeDevices) Upsert(_ context.Context, d domain.Device) (domain.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if prev, ok := f.bySerial[d.Serial]; ok {
		d.ID = prev.ID
		d.CreatedAt = prev.CreatedAt
		d.ProofingState = prev.ProofingState
		if prev.OwnerSubject != d.OwnerSubject {
			d.ProofingState = domain.ProofingNone
		}
	} else {
		d.CreatedAt = now
		d.ProofingState = domain.ProofingNone
	}
	d.UpdatedAt = now
	f.bySerial[d.Serial] = d
	return d, nil
}

func (f *fakeDevices) Get(_ context.Context, id string) (domain.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for serial := range f.bySerial {
		if f.bySerial[serial].ID == id {
			return f.bySerial[serial], nil
		}
	}
	return domain.Device{}, port.NotFoundError{Entity: "device"}
}

func (f *fakeDevices) GetBySerial(_ context.Context, serial string) (domain.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.bySerial[serial]
	if !ok {
		return domain.Device{}, port.NotFoundError{Entity: "device"}
	}
	return d, nil
}

type fakeRegistrations struct {
	mu sync.Mutex
	m  map[string]domain.TPMRegistration
}

func newFakeRegistrations() *fakeRegistrations {
	return &fakeRegistrations{m: map[string]domain.TPMRegistration{}}
}

func (f *fakeRegistrations) Create(_ context.Context, r domain.TPMRegistration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[r.ID] = r
	return nil
}

func (f *fakeRegistrations) Get(_ context.Context, id string) (domain.TPMRegistration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.m[id]
	if !ok {
		return domain.TPMRegistration{}, port.NotFoundError{Entity: "registration"}
	}
	return r, nil
}

func (f *fakeRegistrations) Activate(_ context.Context, id string, at time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.m[id]
	if !ok || r.ActivatedAt != nil || !at.Before(r.ExpiresAt) {
		return false, nil
	}
	r.ActivatedAt = &at
	f.m[id] = r
	return true, nil
}

// fakeTrust is a port.AttestTrustStore over explicit pools; nil pools become
// empty ones, as the real adapter guarantees.
type fakeTrust struct {
	tpm, ak, apple *x509.CertPool
}

func poolOf(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func (f *fakeTrust) TPMRoots() *x509.CertPool  { return orEmpty(f.tpm) }
func (f *fakeTrust) AKRoots() *x509.CertPool   { return orEmpty(f.ak) }
func (f *fakeTrust) AppleRoot() *x509.CertPool { return orEmpty(f.apple) }

func orEmpty(p *x509.CertPool) *x509.CertPool {
	if p == nil {
		return x509.NewCertPool()
	}
	return p
}

// ACME order repos, for the identifier-grammar property.

type fakeOrders struct {
	mu sync.Mutex
	m  map[string]domain.Order
}

func (f *fakeOrders) Create(_ context.Context, o domain.Order) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[o.ID] = o
	return nil
}

func (f *fakeOrders) Get(_ context.Context, id string) (domain.Order, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.m[id]
	if !ok {
		return domain.Order{}, port.NotFoundError{Entity: "order"}
	}
	return o, nil
}

func (f *fakeOrders) Update(ctx context.Context, o domain.Order) error {
	return f.Create(ctx, o)
}

type fakeAuthzs struct {
	mu sync.Mutex
	m  map[string]domain.Authorization
}

func (f *fakeAuthzs) Create(_ context.Context, a domain.Authorization) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[a.ID] = a
	return nil
}

func (f *fakeAuthzs) Get(_ context.Context, id string) (domain.Authorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.m[id]
	if !ok {
		return domain.Authorization{}, port.NotFoundError{Entity: "authorization"}
	}
	return a, nil
}

func (f *fakeAuthzs) ListByOrder(_ context.Context, orderID string) ([]domain.Authorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.Authorization
	for id := range f.m {
		if f.m[id].OrderID == orderID {
			out = append(out, f.m[id])
		}
	}
	return out, nil
}

func (f *fakeAuthzs) Update(ctx context.Context, a domain.Authorization) error {
	return f.Create(ctx, a)
}

type fakeChallenges struct {
	mu sync.Mutex
	m  map[string]domain.Challenge
}

func (f *fakeChallenges) Create(_ context.Context, c domain.Challenge) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[c.ID] = c
	return nil
}

func (f *fakeChallenges) Get(_ context.Context, id string) (domain.Challenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.m[id]
	if !ok {
		return domain.Challenge{}, port.NotFoundError{Entity: "challenge"}
	}
	return c, nil
}

func (f *fakeChallenges) GetByAuthz(_ context.Context, authzID string) (domain.Challenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.m {
		if c.AuthzID == authzID {
			return c, nil
		}
	}
	return domain.Challenge{}, port.NotFoundError{Entity: "challenge"}
}

func (f *fakeChallenges) Update(ctx context.Context, c domain.Challenge) error {
	return f.Create(ctx, c)
}
