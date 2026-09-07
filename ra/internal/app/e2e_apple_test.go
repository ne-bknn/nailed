package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"testing"

	"golang.org/x/crypto/acme"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/testutil/fakeapple"
)

// testApple is the macOS flow (docs/ATTESTATION.md §1.2): an App Attest
// attestation from the synthetic hierarchy the trust store was pointed at,
// plus the key-binding assertion over a software P-256 key standing in for
// the Secure Enclave key; the certificate is issued to that key.
func (e *env) testApple(t *testing.T, ctx context.Context) {
	t.Helper()
	appKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seSPKI, err := x509.MarshalPKIXPublicKey(&seKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := attobj.AppleKeyID(&appKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hw := attobj.AppleIdentifier(keyID)
	en := e.enroll(t, ctx, e.strict.URL, "bob")

	attest := func(t *testing.T, req fakeapple.Request) attobj.ChallengeResponse {
		t.Helper()
		if req.AppKey == nil {
			req.AppKey = appKey
		}
		if req.AppID == "" {
			req.AppID = appleAppID
		}
		resp, aerr := e.apple.Attest(req)
		if aerr != nil {
			t.Fatal(aerr)
		}
		return attobj.NewChallengeResponse(resp.AttObj, req.SESPKI, resp.Assertion)
	}

	order, authz, chal, keyAuth := en.newOrder(t, ctx, hw)
	status, body := en.postChallenge(t, ctx, chal, attest(t, fakeapple.Request{
		KeyAuthorization: keyAuth, SESPKI: seSPKI,
	}))
	if status != http.StatusOK || body["status"] != "valid" {
		t.Fatalf("challenge: status %d body %v", status, body)
	}
	en.expectAuthz(t, ctx, authz, acme.StatusValid)
	leaf, ders := en.finalize(t, ctx, order, seKey)
	if !seKey.PublicKey.Equal(leaf.PublicKey) {
		t.Error("issued cert public key != Secure Enclave key")
	}
	if leaf.Subject.CommonName != "bob" {
		t.Errorf("CN = %q, want bob", leaf.Subject.CommonName)
	}
	e.checkProfile(t, leaf, ders)
	deviceID := e.certDeviceID(t, ctx, leaf)
	if deviceID == "" {
		t.Fatal("certificates.device_id not set")
	}
	var platform, serial, owner, format string
	if qerr := e.pool.QueryRow(ctx,
		`SELECT platform, serial, owner_subject, attestation_format FROM devices WHERE id = $1`, deviceID).
		Scan(&platform, &serial, &owner, &format); qerr != nil {
		t.Fatalf("devices row: %v", qerr)
	}
	if platform != "macos" || serial != hw.Serial || owner != "bob" || format != "apple-appattest" {
		t.Errorf("devices row = %s/%s/%s/%s", platform, serial, owner, format)
	}

	t.Run("csr from a different key", func(t *testing.T) {
		order2, authz2, chal2, keyAuth2 := en.newOrder(t, ctx, hw)
		if st, b := en.postChallenge(t, ctx, chal2, attest(t, fakeapple.Request{
			KeyAuthorization: keyAuth2, SESPKI: seSPKI,
		})); st != http.StatusOK {
			t.Fatalf("challenge: %d %v", st, b)
		}
		en.expectAuthz(t, ctx, authz2, acme.StatusValid)
		csrDER, cerr := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, appKey)
		if cerr != nil {
			t.Fatal(cerr)
		}
		_, _, cerr = en.cl.CreateOrderCert(ctx, order2.FinalizeURL, csrDER, true)
		expectACMEError(t, cerr, "urn:ietf:params:acme:error:badCSR")
	})

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSPKI, err := x509.MarshalPKIXPublicKey(&otherKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	otherCA, err := fakeapple.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	negatives := []struct {
		name string
		req  func(keyAuth string) fakeapple.Request
	}{
		{"missing keyBinding", func(ka string) fakeapple.Request {
			return fakeapple.Request{KeyAuthorization: ka}
		}},
		{"assertion over a different spki", func(ka string) fakeapple.Request {
			return fakeapple.Request{KeyAuthorization: ka, SESPKI: seSPKI, AssertionSPKI: otherSPKI}
		}},
		{"wrong app id", func(ka string) fakeapple.Request {
			return fakeapple.Request{KeyAuthorization: ka, SESPKI: seSPKI, AppID: "OTHERTEAM.other.app"}
		}},
		{"signCount != 0 on attestation", func(ka string) fakeapple.Request {
			return fakeapple.Request{KeyAuthorization: ka, SESPKI: seSPKI, SignCount: 7}
		}},
		{"chain to a different root", func(ka string) fakeapple.Request {
			return fakeapple.Request{KeyAuthorization: ka, SESPKI: seSPKI, Signer: otherCA}
		}},
		{"replayed attestation", func(string) fakeapple.Request {
			return fakeapple.Request{KeyAuthorization: keyAuth, SESPKI: seSPKI}
		}},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			_, a, c, ka := en.newOrder(t, ctx, hw)
			en.expectRejected(t, ctx, c, a, attest(t, tc.req(ka)))
		})
	}
}
