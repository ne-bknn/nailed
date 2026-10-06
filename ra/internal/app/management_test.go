package app_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

type centralRegistry struct {
	mu          sync.Mutex
	device      port.ManagementDevice
	unavailable bool
	published   []domain.Certificate
}

func (m *centralRegistry) Register(_ context.Context, d domain.Device) (port.ManagementDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.device.ID == "" {
		m.device = port.ManagementDevice{ID: "d_central", PersonID: "p_alice", RAID: "ra1", RADeviceID: d.ID, CN: "device-stable", VPNIP: "10.20.0.10", Enabled: true, OwnerEnabled: true}
	}
	return m.device, nil
}

func (m *centralRegistry) Publish(_ context.Context, c domain.Certificate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unavailable {
		return errors.New("management unavailable")
	}
	m.published = append(m.published, c)
	return nil
}

func TestManagementEnrollmentE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL, OpenBao and TPM simulator")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	remote := &centralRegistry{unavailable: true}
	e := startEnv(t, ctx, remote)
	deviceID, hw := e.registerTPM(t, ctx, "alice")
	en := e.enroll(t, ctx, e.strict.URL, "alice")
	signer, err := e.sim.Signer()
	if err != nil {
		t.Fatal(err)
	}
	serials := make([]string, 0, 2)
	for range 2 {
		order, authz, chal, keyAuth := en.newOrder(t, ctx, hw)
		if status, body := en.postChallenge(t, ctx, chal, e.tpmResponse(t, keyAuth)); status != http.StatusOK {
			t.Fatalf("challenge=%d %v", status, body)
		}
		en.expectAuthz(t, ctx, authz, "valid")
		leaf, _ := en.finalize(t, ctx, order, signer)
		if leaf.Subject.CommonName != "device-stable" {
			t.Fatalf("CN=%s", leaf.Subject.CommonName)
		}
		serials = append(serials, baoSerial(leaf.SerialNumber))
	}
	if serials[0] == serials[1] {
		t.Fatal("renewal reused certificate")
	}
	repo := postgres.ManagementRepo{Pool: e.pool}
	pending, err := repo.Pending(ctx)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending=%+v err=%v", pending, err)
	}
	repos := postgres.NewRepos(e.pool)
	for _, c := range pending {
		stored, getErr := repos.Certificates.Get(ctx, c.Serial)
		if getErr != nil {
			t.Fatal(getErr)
		}
		if stored.Subject != "alice" || stored.DeviceID != deviceID {
			t.Fatalf("owner/device lost: %+v", stored)
		}
		block, _ := pem.Decode(c.ManagementPEM)
		if block == nil {
			t.Fatal("public PEM not persisted")
		}
		leaf, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil || leaf.Subject.CommonName != "device-stable" {
			t.Fatalf("pending cert=%v %v", leaf, parseErr)
		}
	}
	// A newly composed worker replays the durable rows after an outage/restart.
	remote.mu.Lock()
	remote.unavailable = false
	remote.mu.Unlock()
	links := &service.ManagementLinks{Remote: remote, Repo: repo, Devices: repos.Devices}
	links.Sync(ctx)
	pending, err = repo.Pending(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatalf("retry pending=%+v %v", pending, err)
	}
	// Revocation racing a stale publication acknowledgment remains pending.
	if err = repos.Certificates.MarkRevoked(ctx, serials[0], time.Now(), 0, "test"); err != nil {
		t.Fatal(err)
	}
	if err = repo.MarkSynced(ctx, serials[0], domain.CertActive); err != nil {
		t.Fatal(err)
	}
	pending, err = repo.Pending(ctx)
	if err != nil || len(pending) != 1 || pending[0].Status != domain.CertRevoked {
		t.Fatalf("revocation lost=%+v %v", pending, err)
	}
	links.Sync(ctx)
	pending, err = repo.Pending(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatalf("revocation pending=%+v %v", pending, err)
	}
	remote.mu.Lock()
	remote.device.Enabled = false
	remote.mu.Unlock()
	if _, err := links.CommonName(ctx, domain.Account{Subject: "alice"}, deviceID); err == nil {
		t.Fatal("disabled device accepted")
	}
	remote.mu.Lock()
	remote.device.Enabled = true
	remote.device.CN = "device-changed"
	remote.mu.Unlock()
	if _, err := links.CommonName(ctx, domain.Account{Subject: "alice"}, deviceID); err == nil {
		t.Fatal("central reassignment accepted")
	}
	if _, err := links.CommonName(ctx, domain.Account{Subject: "bob"}, deviceID); err == nil {
		t.Fatal("device ownership mismatch accepted")
	}
	if err := repo.BindIssuer(ctx, e.idp.issuer()); err != nil {
		t.Fatal(err)
	}
	if err := repo.BindIssuer(ctx, e.idp.issuer()); err != nil {
		t.Fatal(err)
	}
	if err := repo.BindIssuer(ctx, "https://another.example"); err == nil {
		t.Fatal("issuer reassignment accepted")
	}
}

func (*centralRegistry) UpdateProfile(context.Context, domain.Identity) error { return nil }
