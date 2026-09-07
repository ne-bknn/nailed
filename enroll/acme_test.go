package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
)

// attesterFunc adapts a function to Attester.
type attesterFunc func(ctx context.Context, keyAuthorization string) (attobj.ChallengeResponse, error)

func (f attesterFunc) Attest(ctx context.Context, ka string) (attobj.ChallengeResponse, error) {
	return f(ctx, ka)
}

// fixedResponse returns an Attester that always answers with resp and
// records the key authorizations it was asked for.
func fixedResponse(resp attobj.ChallengeResponse, seen *[]string) Attester {
	return attesterFunc(func(_ context.Context, ka string) (attobj.ChallengeResponse, error) {
		*seen = append(*seen, ka)
		return resp, nil
	})
}

// tpmResponse builds a syntactically valid tpm-format challenge response.
func tpmResponse(tb testing.TB) attobj.ChallengeResponse {
	tb.Helper()
	obj, err := attobj.EncodeTPM(&attobj.TPMStatement{
		Version:  attobj.TPMVersion,
		Alg:      attobj.AlgES256,
		Sig:      []byte{1},
		CertInfo: []byte{2},
		PubArea:  []byte{3},
	})
	if err != nil {
		tb.Fatal(err)
	}
	return attobj.NewChallengeResponse(obj, nil, nil)
}

// testKeyAndCSR returns a software "hardware" key and a NewCSR callback
// signing with it.
func testKeyAndCSR(tb testing.TB) (*ecdsa.PrivateKey, func() ([]byte, error)) {
	tb.Helper()
	hw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	newCSR := func() ([]byte, error) {
		return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "nailed-test"},
		}, hw)
	}
	return hw, newCSR
}

func testHardwareModule() attobj.HardwareModule {
	return attobj.TPMIdentifier([]byte("ak-public-area"))
}

func TestEnrollRenewRevoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := newFakeACME(t)
	accountKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hw, newCSR := testKeyAndCSR(t)
	var seen []string

	// First enrollment: EAB → newAccount.
	res, err := Enroll(ctx, Input{
		Directory:      f.directoryURL(),
		EAB:            f.eab(),
		AccountKey:     accountKey,
		HardwareModule: testHardwareModule(),
		Attester:       fixedResponse(tpmResponse(t), &seen),
		NewCSR:         newCSR,
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if len(res.DER) != 2 {
		t.Fatalf("chain length %d, want 2", len(res.DER))
	}
	leaf, err := x509.ParseCertificate(res.DER[0])
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&hw.PublicKey) {
		t.Fatal("leaf was not issued to the CSR key")
	}
	if !strings.HasPrefix(res.AccountURL, f.url("/acct/")) {
		t.Fatalf("AccountURL = %q", res.AccountURL)
	}
	if !bytes.Equal(res.DER[1], f.caDER) {
		t.Fatal("chain[1] is not the CA")
	}

	// Key authorization = token "." thumbprint(account key).
	thumb, _ := acme.JWKThumbprint(accountKey.Public())
	if len(seen) != 1 || seen[0] != f.tokens[0]+"."+thumb {
		t.Fatalf("key authorization %q, want %q", seen, f.tokens[0]+"."+thumb)
	}

	// Renewal: persisted account, no EAB, no newAccount.
	res2, err := Enroll(ctx, Input{
		Directory:      f.directoryURL(),
		AccountKey:     accountKey,
		AccountURL:     res.AccountURL,
		HardwareModule: testHardwareModule(),
		Attester:       fixedResponse(tpmResponse(t), &seen),
		NewCSR:         newCSR,
	})
	if err != nil {
		t.Fatalf("Enroll (renew): %v", err)
	}
	if res2.AccountURL != res.AccountURL {
		t.Fatalf("renewal account %q != %q", res2.AccountURL, res.AccountURL)
	}
	if len(f.accounts) != 1 {
		t.Fatalf("renewal created an account: %d accounts", len(f.accounts))
	}
	if len(seen) != 2 || seen[1] != f.tokens[1]+"."+thumb {
		t.Fatalf("renewal key authorization %q", seen)
	}

	// Revocation through the persisted account.
	if err := Revoke(ctx, f.directoryURL(), accountKey, res.AccountURL, res2.DER[0], 1); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(f.revoked) != 1 || !bytes.Equal(f.revoked[0].der, res2.DER[0]) ||
		f.revoked[0].reason != 1 || f.revoked[0].kid != res.AccountURL {
		t.Fatalf("revocation not recorded as expected: %+v", f.revoked)
	}
}

func TestEnrollStubPostsEmptyPayload(t *testing.T) {
	f := newFakeACME(t)
	f.stub = true
	accountKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, newCSR := testKeyAndCSR(t)
	_, err := Enroll(context.Background(), Input{
		Directory:      f.directoryURL(),
		EAB:            f.eab(),
		AccountKey:     accountKey,
		HardwareModule: testHardwareModule(),
		NewCSR:         newCSR,
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if got := f.seenPayloads(); len(got) != 1 || string(got[0]) != "{}" {
		t.Fatalf("payloads = %q, want [{}]", got)
	}
}

func TestEnrollRSAAccountKey(t *testing.T) {
	f := newFakeACME(t)
	accountKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, newCSR := testKeyAndCSR(t)
	var seen []string
	if _, err := Enroll(context.Background(), Input{
		Directory:      f.directoryURL(),
		EAB:            f.eab(),
		AccountKey:     accountKey,
		HardwareModule: testHardwareModule(),
		Attester:       fixedResponse(tpmResponse(t), &seen),
		NewCSR:         newCSR,
	}); err != nil {
		t.Fatalf("Enroll with RSA account key: %v", err)
	}
}

func TestEnrollRejectedAttestation(t *testing.T) {
	f := newFakeACME(t)
	accountKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, newCSR := testKeyAndCSR(t)
	var seen []string
	_, err := Enroll(context.Background(), Input{
		Directory:      f.directoryURL(),
		EAB:            f.eab(),
		AccountKey:     accountKey,
		HardwareModule: testHardwareModule(),
		Attester:       fixedResponse(attobj.ChallengeResponse{AttObj: "not-cbor"}, &seen),
		NewCSR:         newCSR,
	})
	var ae *acme.Error
	if !errors.As(err, &ae) || !strings.HasSuffix(ae.ProblemType, ":badAttestationStatement") {
		t.Fatalf("err = %v, want badAttestationStatement problem", err)
	}
	if IsAccountRejected(err) {
		t.Fatal("attestation rejection misread as account rejection")
	}
}

func TestEnrollAccountRejected(t *testing.T) {
	f := newFakeACME(t)
	f.rejectKID = true
	accountKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, newCSR := testKeyAndCSR(t)
	_, err := Enroll(context.Background(), Input{
		Directory:      f.directoryURL(),
		AccountKey:     accountKey,
		AccountURL:     f.url("/acct/gone"),
		HardwareModule: testHardwareModule(),
		Attester:       fixedResponse(tpmResponse(t), new([]string)),
		NewCSR:         newCSR,
	})
	if !IsAccountRejected(err) {
		t.Fatalf("err = %v, want account rejection", err)
	}
	if err := Revoke(context.Background(), f.directoryURL(), accountKey, f.url("/acct/gone"), []byte{1}, 0); !IsAccountRejected(err) {
		t.Fatalf("Revoke err = %v, want account rejection", err)
	}
}

func TestEnrollInputValidation(t *testing.T) {
	_, newCSR := testKeyAndCSR(t)
	accountKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cases := map[string]Input{
		"no csr":        {Directory: "d", EAB: &EAB{}, AccountKey: accountKey, HardwareModule: testHardwareModule()},
		"no key":        {Directory: "d", EAB: &EAB{}, NewCSR: newCSR, HardwareModule: testHardwareModule()},
		"no directory":  {EAB: &EAB{}, AccountKey: accountKey, NewCSR: newCSR, HardwareModule: testHardwareModule()},
		"no eab or url": {Directory: "d", AccountKey: accountKey, NewCSR: newCSR, HardwareModule: testHardwareModule()},
		"bad module":    {Directory: "d", EAB: &EAB{}, AccountKey: accountKey, NewCSR: newCSR},
	}
	for name, in := range cases {
		if _, err := Enroll(context.Background(), in); err == nil {
			t.Errorf("%s: Enroll succeeded", name)
		}
	}
}

// genChallengeResponse draws an arbitrary well-formed challenge response:
// a random tpm statement, optionally with a key binding.
func genChallengeResponse() hegel.Generator[attobj.ChallengeResponse] {
	return hegel.Composite(func(tc hegel.TestCase) attobj.ChallengeResponse {
		st := &attobj.TPMStatement{
			Version:  attobj.TPMVersion,
			Alg:      hegel.Draw(tc, hegel.SampledFrom([]int64{attobj.AlgES256, attobj.AlgRS256})),
			Sig:      hegel.Draw(tc, hegel.Binary(1, 96)),
			CertInfo: hegel.Draw(tc, hegel.Binary(1, 256)),
			PubArea:  hegel.Draw(tc, hegel.Binary(1, 128)),
		}
		if hegel.Draw(tc, hegel.Booleans()) {
			st.X5c = hegel.Draw(tc, hegel.Lists(hegel.Binary(1, 64)).MinSize(1).MaxSize(3))
		}
		obj, err := attobj.EncodeTPM(st)
		if err != nil {
			panic(err)
		}
		var spki, assertion []byte
		if hegel.Draw(tc, hegel.Booleans()) {
			spki = hegel.Draw(tc, hegel.Binary(1, 64))
			assertion, err = attobj.EncodeAppleAssertion(&attobj.AppleAssertion{
				Signature:         hegel.Draw(tc, hegel.Binary(1, 64)),
				AuthenticatorData: hegel.Draw(tc, hegel.Binary(1, 64)),
			})
			if err != nil {
				panic(err)
			}
		}
		return attobj.NewChallengeResponse(obj, spki, assertion)
	})
}

// TestChallengePayloadArrivesIntact: whatever the Attester returns reaches
// the server byte-identical (as the JWS payload) and parses there.
func TestChallengePayloadArrivesIntact(t *testing.T) {
	f := newFakeACME(t)
	accountKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, newCSR := testKeyAndCSR(t)
	hegel.Test(t, func(ht *hegel.T) {
		resp := hegel.Draw(ht, genChallengeResponse())
		before := len(f.seenPayloads())
		_, err := Enroll(context.Background(), Input{
			Directory:      f.directoryURL(),
			EAB:            f.eab(),
			AccountKey:     accountKey,
			HardwareModule: testHardwareModule(),
			Attester:       fixedResponse(resp, new([]string)),
			NewCSR:         newCSR,
		})
		if err != nil {
			ht.Fatalf("Enroll: %v", err)
		}
		got := f.seenPayloads()
		if len(got) != before+1 {
			ht.Fatalf("%d payloads recorded, want %d", len(got), before+1)
		}
		want, _ := json.Marshal(resp)
		if !bytes.Equal(got[before], want) {
			ht.Fatalf("payload %s != %s", got[before], want)
		}
		dec, err := attobj.ParseChallengeResponse(got[before])
		if err != nil {
			ht.Fatalf("server-side parse: %v", err)
		}
		if _, err := dec.Object.TPM(); err != nil {
			ht.Fatalf("server-side tpm statement: %v", err)
		}
	}, hegel.WithTestCases(25))
}

// postRaw POSTs a pre-built JWS body to url and returns the status and the
// ACME problem type (empty on success).
func postRaw(tb testing.TB, url string, body []byte) (int, string) {
	tb.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var doc struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(raw, &doc)
	return resp.StatusCode, doc.Type
}

// TestNonceNeverAcceptedTwice: a challenge POST replayed with the same nonce
// (or sent with a nonce the server never issued) is refused with badNonce,
// whatever the payload.
func TestNonceNeverAcceptedTwice(t *testing.T) {
	f := newFakeACME(t)
	f.stub = true
	ctx := context.Background()
	accountKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, newCSR := testKeyAndCSR(t)
	// One real enrollment so that the account exists on the server.
	res, err := Enroll(ctx, Input{
		Directory:      f.directoryURL(),
		EAB:            f.eab(),
		AccountKey:     accountKey,
		HardwareModule: testHardwareModule(),
		NewCSR:         newCSR,
	})
	if err != nil {
		t.Fatal(err)
	}
	hegel.Test(t, func(ht *hegel.T) {
		// A fresh order gives a fresh challenge URL.
		cl := &acme.Client{Key: accountKey, DirectoryURL: f.directoryURL(), KID: acme.KeyID(res.AccountURL)}
		order, err := cl.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "hardware-module", Value: testHardwareModule().String()}})
		if err != nil {
			ht.Fatalf("order: %v", err)
		}
		authz, err := cl.GetAuthorization(ctx, order.AuthzURLs[0])
		if err != nil {
			ht.Fatalf("authz: %v", err)
		}
		chalURL := deviceAttestChallenge(authz).URI

		var payload []byte
		if hegel.Draw(ht, hegel.Booleans()) {
			payload = []byte("{}")
		} else {
			payload, _ = json.Marshal(hegel.Draw(ht, genChallengeResponse()))
		}
		nonce, err := fetchNonce(ctx, http.DefaultClient, f.url("/new-nonce"))
		if err != nil {
			ht.Fatalf("nonce: %v", err)
		}
		if hegel.Draw(ht, hegel.Booleans()) {
			// A nonce the server never issued.
			nonce = hegel.Draw(ht, hegel.Text().Alphabet("abcdefghijklmnopqrstuvwxyz0123456789-_").MinSize(1).MaxSize(32))
			forged, signErr := signChallenge(accountKey, res.AccountURL, nonce, chalURL, payload)
			if signErr != nil {
				ht.Fatal(signErr)
			}
			if status, typ := postRaw(ht, chalURL, forged); status != http.StatusBadRequest || !strings.HasSuffix(typ, ":badNonce") {
				ht.Fatalf("unissued nonce: %d %s", status, typ)
			}
			return
		}
		body, err := signChallenge(accountKey, res.AccountURL, nonce, chalURL, payload)
		if err != nil {
			ht.Fatal(err)
		}
		status, typ := postRaw(ht, chalURL, body)
		if status != http.StatusOK && !strings.HasSuffix(typ, ":badAttestationStatement") {
			ht.Fatalf("first post: %d %s", status, typ)
		}
		replays := hegel.Draw(ht, hegel.Integers(1, 3))
		for range replays {
			if status, typ := postRaw(ht, chalURL, body); status != http.StatusBadRequest || !strings.HasSuffix(typ, ":badNonce") {
				ht.Fatalf("replay: %d %s", status, typ)
			}
		}
	}, hegel.WithTestCases(25))
}

func TestJWSAlgorithm(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := jwsAlgorithm(p384.Public()); err == nil {
		t.Fatal("P-384 accepted")
	}
	if _, err := jwsAlgorithm("not a key"); err == nil {
		t.Fatal("string accepted")
	}
}
