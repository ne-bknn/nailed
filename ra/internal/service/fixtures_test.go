package service_test

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/attest"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/service"
	"github.com/ne-bknn/nailed/ra/internal/testutil/fakeapple"
	"github.com/ne-bknn/nailed/ra/internal/testutil/tpmsim"
)

// tpmFixture is ONE simulator-backed device per test process (the reference
// simulator is a process-wide singleton and RSA EK generation is slow), with
// a vendor EK certificate and one valid TPM2_Certify for a random key
// authorization. Tests derive mutations from it.
type tpmFixture struct {
	dev     *tpmsim.Device
	vendor  *tpmsim.VendorCA
	ekCert  []byte
	akCert  []byte
	keyAuth string
	// certInfo/sig are the valid Certify outputs for keyAuth.
	certInfo, sig []byte
	leafSPKI      []byte
	serial        string
	trust         *fakeTrust
}

var tpmOnce = sync.OnceValues(func() (*tpmFixture, error) {
	dev, err := tpmsim.New()
	if err != nil {
		return nil, err
	}
	vendor, err := tpmsim.NewVendorCA("nailed Test TPM Vendor")
	if err != nil {
		return nil, err
	}
	ekPub, err := dev.EK.PublicKey()
	if err != nil {
		return nil, err
	}
	ekCert, err := vendor.IssueEKCert(ekPub)
	if err != nil {
		return nil, err
	}
	akPub, err := dev.AK.PublicKey()
	if err != nil {
		return nil, err
	}
	akCert, err := vendor.IssueAKCert(akPub)
	if err != nil {
		return nil, err
	}
	token := make([]byte, 16)
	if _, rerr := rand.Read(token); rerr != nil {
		return nil, rerr
	}
	keyAuth := base64.RawURLEncoding.EncodeToString(token) + ".thumbprint"
	certInfo, sig, err := dev.Certify(attobj.KeyAuthorizationHash(keyAuth))
	if err != nil {
		return nil, err
	}
	leaf, err := attest.ParsePublic(dev.Leaf.PubArea)
	if err != nil {
		return nil, err
	}
	spki, err := attest.SPKI(leaf)
	if err != nil {
		return nil, err
	}
	return &tpmFixture{
		dev: dev, vendor: vendor, ekCert: ekCert, akCert: akCert, keyAuth: keyAuth,
		certInfo: certInfo, sig: sig, leafSPKI: spki,
		serial: attobj.TPMSerial(dev.AK.PubArea),
		trust:  &fakeTrust{tpm: poolOf(vendor.Cert), ak: poolOf(vendor.Cert)},
	}, nil
})

func loadTPMFixture(tb testing.TB) *tpmFixture {
	tb.Helper()
	f, err := tpmOnce()
	if err != nil {
		tb.Fatalf("tpm fixture: %v", err)
	}
	return f
}

// registeredDevice is the registry row privacy-CA registration would have
// created for the fixture's AK.
func (f *tpmFixture) registeredDevice(owner string) domain.Device {
	return domain.Device{
		ID: "dev-1", OwnerSubject: owner, Platform: domain.PlatformLinux,
		AttestationFormat: domain.AttestTPM, Serial: f.serial, AKPub: f.dev.AK.PubArea,
		EKCert: f.ekCert, ProofingState: domain.ProofingNone,
	}
}

// validator builds the strict service over fake repos holding the given
// devices.
func (f *tpmFixture) validator(devices ...domain.Device) *service.Attestation {
	return &service.Attestation{
		Trust:   f.trust,
		Devices: newFakeDevices(devices...),
		Now:     time.Now,
	}
}

// payload builds the challenge POST body for a tpm statement.
func tpmPayload(tb testing.TB, st *attobj.TPMStatement) []byte {
	tb.Helper()
	attObj, err := attobj.EncodeTPM(st)
	if err != nil {
		tb.Fatalf("EncodeTPM: %v", err)
	}
	body, err := json.Marshal(attobj.NewChallengeResponse(attObj, nil, nil))
	if err != nil {
		tb.Fatal(err)
	}
	return body
}

func (f *tpmFixture) statement() *attobj.TPMStatement {
	return &attobj.TPMStatement{
		Version: attobj.TPMVersion, Alg: attobj.AlgES256,
		Sig: f.sig, CertInfo: f.certInfo, PubArea: f.dev.Leaf.PubArea,
	}
}

// Challenge-side inputs for the fixture.
func (f *tpmFixture) inputs() (domain.Account, domain.Challenge, domain.Authorization) {
	return domain.Account{ID: "acct-1", Subject: "alice", Tier: domain.Tier1, Status: domain.AccountValid},
		domain.Challenge{
			ID: "ch-1", AuthzID: "authz-1", Type: domain.ChallengeDeviceAttest01,
			KeyAuthorization: f.keyAuth, Status: domain.ChallengePending,
		},
		domain.Authorization{
			ID: "authz-1", OrderID: "order-1", Status: domain.AuthzPending,
			Identifier: domain.Identifier{
				Type: domain.IdentifierHardwareModule, Value: attobj.TPMIdentifier(f.dev.AK.PubArea).String(),
			},
		}
}

// appleFixture is a synthetic App Attest hierarchy plus a foreign one.
type appleFixture struct {
	ca, other *fakeapple.CA
	trust     *fakeTrust
}

var appleOnce = sync.OnceValues(func() (*appleFixture, error) {
	ca, err := fakeapple.NewCA()
	if err != nil {
		return nil, err
	}
	other, err := fakeapple.NewCA()
	if err != nil {
		return nil, err
	}
	return &appleFixture{ca: ca, other: other, trust: &fakeTrust{apple: poolOf(ca.Root)}}, nil
})

func loadAppleFixture(tb testing.TB) *appleFixture {
	tb.Helper()
	f, err := appleOnce()
	if err != nil {
		tb.Fatalf("apple fixture: %v", err)
	}
	return f
}

func (f *appleFixture) validator(appID string, development bool) (*service.Attestation, *fakeDevices) {
	devices := newFakeDevices()
	return &service.Attestation{
		Trust: f.trust, Devices: devices, AppleAppID: appID, AppleDevelopment: development, Now: time.Now,
	}, devices
}

// applePayload builds the challenge POST body for a synthesized attestation.
func applePayload(tb testing.TB, resp *fakeapple.Response, spki []byte) []byte {
	tb.Helper()
	body, err := json.Marshal(attobj.NewChallengeResponse(resp.AttObj, spki, resp.Assertion))
	if err != nil {
		tb.Fatal(err)
	}
	return body
}

// spkiOf is the SubjectPublicKeyInfo DER of a public key.
func spkiOf(tb testing.TB, pub any) []byte {
	tb.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		tb.Fatal(err)
	}
	return der
}
