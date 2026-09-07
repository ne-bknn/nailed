package service

import (
	"encoding/pem"
	"errors"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/ra/internal/ari"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

func pemEncode(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestCRLReasonAllowedSet pins the client-allowed reason codes: exactly
// RFC 5280 minus cACompromise (2), removeFromCRL (8) and the unassigned 7.
func TestCRLReasonAllowedSet(t *testing.T) {
	allowed := []domain.CRLReason{0, 1, 3, 4, 5, 6, 9, 10}
	hegel.Test(t, func(ht *hegel.T) {
		code := domain.CRLReason(hegel.Draw(ht, hegel.OneOf(
			hegel.Integers(-1000, 1000),
			hegel.Integers(0, 11),
		)))
		want := slices.Contains(allowed, code)
		if got := code.Allowed(); got != want {
			ht.Fatalf("CRLReason(%d).Allowed() = %v, want %v", code, got, want)
		}
	})
}

// revocationFixture is a Revocation over fakes with two accounts, two
// devices and a handful of certificates.
type revocationFixture struct {
	svc      *Revocation
	certs    *fakeCertRepo
	accounts *fakeAccountRepo
	ca       *fakeCA
	ca509    *testCA
	now      time.Time
	hooks    int
	// der/key by serial for the DER-based paths.
	der map[string][]byte
}

func newRevocationFixture(t *testing.T) *revocationFixture {
	t.Helper()
	now := time.Date(2026, 9, 7, 12, 0, 0, 0, time.UTC)
	f := &revocationFixture{
		ca509: newTestCA(t),
		ca:    &fakeCA{revokedAt: now.Add(time.Minute)},
		now:   now,
		der:   map[string][]byte{},
	}
	f.certs = newFakeCertRepo()
	f.accounts = newFakeAccountRepo(
		domain.Account{ID: "acc-alice", Subject: "alice", Status: domain.AccountValid},
		domain.Account{ID: "acc-alice-laptop", Subject: "alice", Status: domain.AccountValid},
		domain.Account{ID: "acc-bob", Subject: "bob", Status: domain.AccountValid},
	)
	f.svc = &Revocation{
		Certs:        f.certs,
		Accounts:     f.accounts,
		DeviceOwners: fakeDeviceOwners{"dev-alice": "alice", "dev-bob": "bob"},
		CA:           f.ca,
		Now:          func() time.Time { return now },
		OnRevoked:    func() { f.hooks++ },
	}
	return f
}

// add issues and indexes a certificate under the index key.
func (f *revocationFixture) add(t *testing.T, serial int64, key, subject, account, device string) {
	t.Helper()
	der, _ := f.ca509.leaf(t, serial, f.now.Add(-time.Hour), f.now.Add(23*time.Hour))
	cert := domain.Certificate{
		Serial:    key,
		AccountID: account,
		Subject:   subject,
		Tier:      domain.Tier1,
		DeviceID:  device,
		NotAfter:  f.now.Add(23 * time.Hour),
		Status:    domain.CertActive,
	}
	if err := fillIssuedFields(&cert, pemEncode(der)); err != nil {
		t.Fatal(err)
	}
	if err := f.certs.Create(t.Context(), cert); err != nil {
		t.Fatal(err)
	}
	f.der[key] = der
}

func (f *revocationFixture) status(t *testing.T, serial string) domain.Certificate {
	t.Helper()
	c, err := f.certs.Get(t.Context(), serial)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRevokeBySerial(t *testing.T) {
	f := newRevocationFixture(t)
	f.add(t, 10, "s10", "alice", "acc-alice", "")

	cert, err := f.svc.RevokeBySerial(t.Context(), "s10", domain.ReasonKeyCompromise, "test")
	if err != nil {
		t.Fatal(err)
	}
	if cert.Status != domain.CertRevoked || cert.ReasonCode != domain.ReasonKeyCompromise {
		t.Fatalf("returned cert %+v not revoked with keyCompromise", cert)
	}
	stored := f.status(t, "s10")
	if stored.Status != domain.CertRevoked || stored.RevokedAt == nil || !stored.RevokedAt.Equal(f.ca.revokedAt) {
		t.Fatalf("index row %+v: want revoked at the CA time %s", stored, f.ca.revokedAt)
	}
	if got := f.ca.revokedSerials(); !slices.Equal(got, []string{"s10"}) {
		t.Fatalf("CA revoked %v, want [s10]", got)
	}
	if f.hooks != 1 {
		t.Fatalf("OnRevoked ran %d times, want 1", f.hooks)
	}

	t.Run("second time is alreadyRevoked without touching the CA", func(t *testing.T) {
		_, err := f.svc.RevokeBySerial(t.Context(), "s10", domain.ReasonUnspecified, "test")
		if !errors.Is(err, ErrAlreadyRevoked) {
			t.Fatalf("err = %v, want ErrAlreadyRevoked", err)
		}
		if len(f.ca.revokedSerials()) != 1 || f.hooks != 1 {
			t.Fatal("already-revoked path reached the CA or the hook")
		}
	})
	t.Run("bad reason is rejected before the CA", func(t *testing.T) {
		f.add(t, 11, "s11", "alice", "acc-alice", "")
		for _, code := range []domain.CRLReason{domain.ReasonCACompromise, 7, domain.ReasonRemoveFromCRL, 42} {
			if _, err := f.svc.RevokeBySerial(t.Context(), "s11", code, "test"); !errors.Is(err, ErrBadReason) {
				t.Fatalf("reason %d: err = %v, want ErrBadReason", code, err)
			}
		}
		if f.status(t, "s11").Status != domain.CertActive {
			t.Fatal("bad reason changed the index")
		}
	})
	t.Run("unknown serial", func(t *testing.T) {
		var nf port.NotFoundError
		if _, err := f.svc.RevokeBySerial(t.Context(), "nope", domain.ReasonUnspecified, "test"); !errors.As(err, &nf) {
			t.Fatalf("err = %v, want NotFoundError", err)
		}
	})
}

func TestRevokeBySerialCAOutcomes(t *testing.T) {
	t.Run("CA already revoked still marks the index", func(t *testing.T) {
		f := newRevocationFixture(t)
		f.add(t, 20, "s20", "alice", "acc-alice", "")
		f.ca.revokeErr = port.ErrAlreadyRevoked
		cert, err := f.svc.RevokeBySerial(t.Context(), "s20", domain.ReasonSuperseded, "test")
		if err != nil {
			t.Fatal(err)
		}
		if cert.Status != domain.CertRevoked || !cert.RevokedAt.Equal(f.now) {
			t.Fatalf("cert %+v: want revoked at now (%s) when the CA has no time to give", cert, f.now)
		}
		if f.status(t, "s20").Status != domain.CertRevoked || f.hooks != 1 {
			t.Fatal("index not marked / hook not run")
		}
	})
	t.Run("CA failure leaves the index untouched", func(t *testing.T) {
		f := newRevocationFixture(t)
		f.add(t, 21, "s21", "alice", "acc-alice", "")
		f.ca.revokeErr = errors.New("openbao down")
		if _, err := f.svc.RevokeBySerial(t.Context(), "s21", domain.ReasonUnspecified, "test"); err == nil {
			t.Fatal("CA failure not reported")
		}
		if f.status(t, "s21").Status != domain.CertActive || f.hooks != 0 {
			t.Fatal("index marked or hook run despite CA failure")
		}
	})
}

func TestRevokeForAccountAndCertKey(t *testing.T) {
	f := newRevocationFixture(t)
	alice := domain.Account{ID: "acc-alice", Subject: "alice", Status: domain.AccountValid}
	bob := domain.Account{ID: "acc-bob", Subject: "bob", Status: domain.AccountValid}
	f.add(t, 30, "s30", "alice", "acc-alice", "")
	f.add(t, 31, "s31", "alice", "acc-alice", "")
	f.add(t, 32, "s32", "alice", "", "") // indexed before the lifecycle migration

	if _, err := f.svc.RevokeForAccount(t.Context(), bob, f.der["s30"], domain.ReasonUnspecified); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("bob revoking alice's cert: %v, want ErrNotOwner", err)
	}
	if _, err := f.svc.RevokeForAccount(t.Context(), alice, f.der["s32"], domain.ReasonUnspecified); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("cert without account: %v, want ErrNotOwner", err)
	}
	if _, err := f.svc.RevokeForAccount(t.Context(), alice, []byte("garbage"), domain.ReasonUnspecified); !errors.Is(err, ErrBadCertificate) {
		t.Fatalf("garbage DER: %v, want ErrBadCertificate", err)
	}
	unknownDER, _ := f.ca509.leaf(t, 99, f.now, f.now.Add(time.Hour))
	var nf port.NotFoundError
	if _, err := f.svc.RevokeForAccount(t.Context(), alice, unknownDER, domain.ReasonUnspecified); !errors.As(err, &nf) {
		t.Fatalf("unindexed cert: %v, want NotFoundError", err)
	}
	if f.status(t, "s30").Status != domain.CertActive {
		t.Fatal("a rejected request revoked s30")
	}

	if _, err := f.svc.RevokeForAccount(t.Context(), alice, f.der["s30"], domain.ReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RevokeByCertKey(t.Context(), f.der["s31"], domain.ReasonSuperseded); err != nil {
		t.Fatal(err)
	}
	for serial, want := range map[string]domain.CRLReason{"s30": domain.ReasonKeyCompromise, "s31": domain.ReasonSuperseded} {
		if c := f.status(t, serial); c.Status != domain.CertRevoked || c.ReasonCode != want {
			t.Fatalf("%s = %+v, want revoked with %s", serial, c, want)
		}
	}
	// The presented certificate is looked up by its own ARI id, never by a
	// client-named serial.
	if id, _ := ari.FromCertificate(mustParse(t, f.der["s30"])); f.status(t, "s30").ARICertID != id {
		t.Fatal("index ARI id differs from the presented certificate's")
	}
}

func TestRevokeBySubject(t *testing.T) {
	f := newRevocationFixture(t)
	f.add(t, 40, "s40", "alice", "acc-alice", "")
	if _, err := f.svc.RevokeBySubject(t.Context(), "bob", "s40", domain.ReasonUnspecified); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("bob revoking alice's cert: %v, want ErrNotOwner", err)
	}
	if _, err := f.svc.RevokeBySubject(t.Context(), "alice", "s40", domain.ReasonCessationOfOperation); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RevokeBySubject(t.Context(), "alice", "s40", domain.ReasonUnspecified); !errors.Is(err, ErrAlreadyRevoked) {
		t.Fatalf("second self-revoke: %v, want ErrAlreadyRevoked", err)
	}
}

func TestRevokeDevice(t *testing.T) {
	f := newRevocationFixture(t)
	// alice: two active on the laptop (one from a laptop-only account, one
	// from her main account), one already revoked on it, one elsewhere.
	f.add(t, 50, "s50", "alice", "acc-alice", "dev-alice")
	f.add(t, 51, "s51", "alice", "acc-alice-laptop", "dev-alice")
	f.add(t, 52, "s52", "alice", "acc-alice", "dev-alice")
	f.add(t, 53, "s53", "alice", "acc-alice", "")
	if _, err := f.svc.RevokeBySerial(t.Context(), "s52", domain.ReasonUnspecified, "setup"); err != nil {
		t.Fatal(err)
	}
	f.hooks = 0
	f.add(t, 60, "s60", "bob", "acc-bob", "dev-bob")

	if _, err := f.svc.RevokeDevice(t.Context(), "dev-alice", "bob", domain.ReasonUnspecified); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("bob revoking alice's device: %v, want ErrNotOwner", err)
	}
	var nf port.NotFoundError
	if _, err := f.svc.RevokeDevice(t.Context(), "dev-none", "alice", domain.ReasonUnspecified); !errors.As(err, &nf) {
		t.Fatalf("unknown device: %v, want NotFoundError", err)
	}
	if _, err := f.svc.RevokeDevice(t.Context(), "dev-alice", "alice", domain.ReasonCACompromise); !errors.Is(err, ErrBadReason) {
		t.Fatalf("bad reason: %v, want ErrBadReason", err)
	}

	serials, err := f.svc.RevokeDevice(t.Context(), "dev-alice", "alice", domain.ReasonKeyCompromise)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(serials, []string{"s50", "s51"}) {
		t.Fatalf("revoked %v, want [s50 s51] (active certs on the device only)", serials)
	}
	for _, s := range []string{"s50", "s51", "s52"} {
		if f.status(t, s).Status != domain.CertRevoked {
			t.Fatalf("%s not revoked", s)
		}
	}
	for _, s := range []string{"s53", "s60"} {
		if f.status(t, s).Status != domain.CertActive {
			t.Fatalf("%s revoked but is not on the device", s)
		}
	}
	if f.hooks != 2 {
		t.Fatalf("OnRevoked ran %d times, want 2", f.hooks)
	}

	// docs/ATTESTATION.md §5: accounts that only ever enrolled through the
	// device are revoked; the main account has s53 elsewhere and survives.
	laptop, _ := f.accounts.Get(t.Context(), "acc-alice-laptop")
	main, _ := f.accounts.Get(t.Context(), "acc-alice")
	bob, _ := f.accounts.Get(t.Context(), "acc-bob")
	if laptop.Status != domain.AccountRevoked {
		t.Fatalf("laptop-only account status %s, want revoked", laptop.Status)
	}
	if main.Status != domain.AccountValid || bob.Status != domain.AccountValid {
		t.Fatalf("accounts with certificates elsewhere changed: main %s bob %s", main.Status, bob.Status)
	}
}
