package service_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/attest"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
	"github.com/ne-bknn/nailed/ra/internal/testutil/tpmsim"
)

// Credential protection round-trips any secret the TPM can carry: what
// MakeCredential wraps to the EK for the AK's Name, ActivateCredential on
// that TPM recovers.
func TestCredentialRoundTrip(t *testing.T) {
	f := loadTPMFixture(t)
	ekPub, err := f.dev.EK.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	hegel.Test(t, func(ht *hegel.T) {
		secret := hegel.Draw(ht, hegel.Binary(1, 32))
		blob, enc, err := attest.MakeCredential(&f.dev.AK.Public, ekPub, secret)
		if err != nil {
			ht.Fatalf("MakeCredential: %v", err)
		}
		got, err := f.dev.ActivateCredential(blob, enc)
		if err != nil {
			ht.Fatalf("ActivateCredential: %v", err)
		}
		if !bytes.Equal(got, secret) {
			ht.Fatalf("recovered %x, want %x", got, secret)
		}
	}, hegel.WithTestCases(20))
}

// clock is a settable Now for the registration service.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newRegistration(f *tpmFixture, clk *clock) (*service.TPMRegistration, *fakeDevices) {
	devices := newFakeDevices()
	return &service.TPMRegistration{
		Trust: f.trust, Devices: devices, Registrations: newFakeRegistrations(), TTL: 5 * time.Minute, Now: clk.Now,
	}, devices
}

func TestTPMRegistrationFlow(t *testing.T) {
	f := loadTPMFixture(t)
	ctx := t.Context()
	alice := domain.Identity{Subject: "alice"}

	t.Run("register and activate", func(t *testing.T) {
		clk := &clock{now: time.Now()}
		svc, devices := newRegistration(f, clk)
		reg, err := svc.Register(ctx, alice, domain.PlatformLinux, f.ekCert, f.dev.AK.PubArea)
		if err != nil {
			t.Fatalf("Register: %v", err)
		}
		if !reg.ExpiresAt.Equal(clk.now.Add(5 * time.Minute)) {
			t.Errorf("expires %v, want +5m", reg.ExpiresAt)
		}
		secret, err := f.dev.ActivateCredential(reg.CredentialBlob, reg.EncryptedSecret)
		if err != nil {
			t.Fatalf("ActivateCredential: %v", err)
		}
		dev, err := svc.Activate(ctx, alice, reg.ID, secret)
		if err != nil {
			t.Fatalf("Activate: %v", err)
		}
		if dev.Serial != attobj.TPMSerial(f.dev.AK.PubArea) || dev.OwnerSubject != "alice" ||
			dev.Platform != domain.PlatformLinux || !bytes.Equal(dev.AKPub, f.dev.AK.PubArea) ||
			!bytes.Equal(dev.EKCert, f.ekCert) || len(dev.EKPub) == 0 {
			t.Errorf("device %+v", dev)
		}
		if _, gerr := devices.GetBySerial(ctx, dev.Serial); gerr != nil {
			t.Errorf("device not stored: %v", gerr)
		}
		// Spent: a second activation is gone.
		if _, aerr := svc.Activate(ctx, alice, reg.ID, secret); !errors.Is(aerr, service.ErrRegistrationExpired) {
			t.Errorf("second activate: err = %v", aerr)
		}
		// Re-registration by the same subject keeps the device id.
		reg2, err := svc.Register(ctx, alice, domain.PlatformLinux, f.ekCert, f.dev.AK.PubArea)
		if err != nil {
			t.Fatal(err)
		}
		secret2, err := f.dev.ActivateCredential(reg2.CredentialBlob, reg2.EncryptedSecret)
		if err != nil {
			t.Fatal(err)
		}
		dev2, err := svc.Activate(ctx, alice, reg2.ID, secret2)
		if err != nil {
			t.Fatal(err)
		}
		if dev2.ID != dev.ID {
			t.Errorf("re-registration changed the device id %q → %q", dev.ID, dev2.ID)
		}
	})

	t.Run("wrong secret spends the registration", func(t *testing.T) {
		clk := &clock{now: time.Now()}
		svc, _ := newRegistration(f, clk)
		reg, err := svc.Register(ctx, alice, domain.PlatformWindows, f.ekCert, f.dev.AK.PubArea)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := f.dev.ActivateCredential(reg.CredentialBlob, reg.EncryptedSecret)
		if err != nil {
			t.Fatal(err)
		}
		wrong := bytes.Clone(secret)
		wrong[0] ^= 1
		if _, err := svc.Activate(ctx, alice, reg.ID, wrong); !errors.Is(err, service.ErrActivationFailed) {
			t.Errorf("wrong secret: err = %v", err)
		}
		if _, err := svc.Activate(ctx, alice, reg.ID, secret); !errors.Is(err, service.ErrRegistrationExpired) {
			t.Errorf("retry after wrong secret: err = %v", err)
		}
	})

	t.Run("expired", func(t *testing.T) {
		clk := &clock{now: time.Now()}
		svc, _ := newRegistration(f, clk)
		reg, err := svc.Register(ctx, alice, domain.PlatformLinux, f.ekCert, f.dev.AK.PubArea)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := f.dev.ActivateCredential(reg.CredentialBlob, reg.EncryptedSecret)
		if err != nil {
			t.Fatal(err)
		}
		clk.now = clk.now.Add(6 * time.Minute)
		if _, err := svc.Activate(ctx, alice, reg.ID, secret); !errors.Is(err, service.ErrRegistrationExpired) {
			t.Errorf("expired: err = %v", err)
		}
	})

	t.Run("another subject cannot activate", func(t *testing.T) {
		clk := &clock{now: time.Now()}
		svc, _ := newRegistration(f, clk)
		reg, err := svc.Register(ctx, alice, domain.PlatformLinux, f.ekCert, f.dev.AK.PubArea)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := f.dev.ActivateCredential(reg.CredentialBlob, reg.EncryptedSecret)
		if err != nil {
			t.Fatal(err)
		}
		var nf port.NotFoundError
		if _, err := svc.Activate(ctx, domain.Identity{Subject: "bob"}, reg.ID, secret); !errors.As(err, &nf) {
			t.Errorf("bob: err = %v", err)
		}
		if _, err := svc.Activate(ctx, alice, "no-such", secret); !errors.As(err, &nf) {
			t.Errorf("unknown id: err = %v", err)
		}
	})

	t.Run("register rejections", func(t *testing.T) {
		clk := &clock{now: time.Now()}
		svc, _ := newRegistration(f, clk)
		other, err := tpmsim.NewVendorCA("Untrusted Vendor")
		if err != nil {
			t.Fatal(err)
		}
		ekPub, err := f.dev.EK.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		foreignEK, err := other.IssueEKCert(ekPub)
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name     string
			platform domain.Platform
			ekCert   []byte
			akPub    []byte
			want     error
		}{
			{"untrusted ek", domain.PlatformLinux, foreignEK, f.dev.AK.PubArea, service.ErrUntrustedEK},
			{"garbage ek", domain.PlatformLinux, []byte{1, 2, 3}, f.dev.AK.PubArea, service.ErrUntrustedEK},
			{"unrestricted ak", domain.PlatformLinux, f.ekCert, f.dev.Leaf.PubArea, service.ErrBadRegistration},
			{"garbage ak", domain.PlatformLinux, f.ekCert, []byte{1, 2, 3}, service.ErrBadRegistration},
			{"macos platform", domain.PlatformMacOS, f.ekCert, f.dev.AK.PubArea, service.ErrBadRegistration},
			{"unknown platform", "toaster", f.ekCert, f.dev.AK.PubArea, service.ErrBadRegistration},
		}
		for _, tc := range cases {
			_, err := svc.Register(ctx, alice, tc.platform, tc.ekCert, tc.akPub)
			if !errors.Is(err, tc.want) {
				t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
			}
		}
	})
}
