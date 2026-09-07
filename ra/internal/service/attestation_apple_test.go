package service_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/service"
	"github.com/ne-bknn/nailed/ra/internal/testutil/fakeapple"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// appleCase draws one honest attestation: fresh App Attest and Secure
// Enclave keys, a random App ID and key authorization.
type appleCase struct {
	appKey  *ecdsa.PrivateKey
	seSPKI  []byte
	appID   string
	keyAuth string
	acc     domain.Account
	ch      domain.Challenge
	authz   domain.Authorization
	request fakeapple.Request
}

func drawAppleCase(ht *hegel.T) *appleCase {
	appKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		ht.Fatal(err)
	}
	seKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		ht.Fatal(err)
	}
	c := &appleCase{
		appKey:  appKey,
		seSPKI:  spkiOf(ht, &seKey.PublicKey),
		appID:   hegel.Draw(ht, hegel.FromRegex(`[A-Z0-9]{10}\.[a-z]{2,8}(\.[a-z]{2,8}){1,3}`, true)),
		keyAuth: hegel.Draw(ht, hegel.FromRegex(`[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`, true)),
	}
	keyID, err := attobj.AppleKeyID(&appKey.PublicKey)
	if err != nil {
		ht.Fatal(err)
	}
	c.acc = domain.Account{ID: "acct-1", Subject: "alice", Tier: domain.Tier1, Status: domain.AccountValid}
	c.ch = domain.Challenge{ID: "ch-1", AuthzID: "authz-1", KeyAuthorization: c.keyAuth}
	c.authz = domain.Authorization{ID: "authz-1", OrderID: "order-1", Identifier: domain.Identifier{
		Type: domain.IdentifierHardwareModule, Value: attobj.AppleIdentifier(keyID).String(),
	}}
	c.request = fakeapple.Request{AppKey: appKey, AppID: c.appID, KeyAuthorization: c.keyAuth, SESPKI: c.seSPKI}
	return c
}

// An honest attestation from the trusted hierarchy is accepted, attests the
// Secure Enclave key, and registers the device under the account's subject.
func TestAppleValidAccepted(t *testing.T) {
	f := loadAppleFixture(t)
	ctx := t.Context()
	hegel.Test(t, func(ht *hegel.T) {
		c := drawAppleCase(ht)
		dev := hegel.Draw(ht, hegel.Booleans())
		if dev {
			c.request.AAGUID = "appattestdevelop"
		}
		resp, err := f.ca.Attest(c.request)
		if err != nil {
			ht.Fatal(err)
		}
		v, devices := f.validator(c.appID, dev)
		res, err := v.Validate(ctx, c.acc, c.ch, c.authz, applePayload(ht, resp, c.seSPKI))
		if err != nil {
			ht.Fatalf("Validate: %v", err)
		}
		if !res.Trusted() || !bytes.Equal(res.AttestedPub, c.seSPKI) || res.Format != domain.AttestAppleAppAttest {
			ht.Fatalf("result %+v", res)
		}
		stored, err := devices.Get(ctx, res.DeviceID)
		if err != nil {
			ht.Fatalf("device not registered: %v", err)
		}
		if stored.OwnerSubject != "alice" || stored.Platform != domain.PlatformMacOS ||
			stored.Serial != res.HardwareIdentity || stored.Serial+"/"+attobj.OIDAppAttest != c.authz.Identifier.Value {
			ht.Fatalf("device %+v", stored)
		}
	}, hegel.WithTestCases(30))
}

// Every mutation of an honest attestation is rejected.
func TestAppleMutationsRejected(t *testing.T) {
	f := loadAppleFixture(t)
	ctx := t.Context()
	mutations := []string{
		"missing keyBinding", "assertion over another spki", "wrong app id", "attestation signCount",
		"foreign root", "development aaguid", "wrong nonce", "credentialId", "assertion signCount 0",
		"authData bit flip", "assertion bit flip", "wrong identifier", "spki not p256", "rpIdHash",
	}
	hegel.Test(t, func(ht *hegel.T) {
		c := drawAppleCase(ht)
		mutation := hegel.Draw(ht, hegel.SampledFrom(mutations))
		appID := c.appID
		spki := c.seSPKI
		req := c.request
		switch mutation {
		case "missing keyBinding":
			req.SESPKI = nil
		case "assertion over another spki":
			otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				ht.Fatal(err)
			}
			req.AssertionSPKI = spkiOf(ht, &otherKey.PublicKey)
		case "wrong app id":
			appID = c.appID + "x"
		case "attestation signCount":
			req.SignCount = hegel.Draw(ht, hegel.Integers[uint32](1, 1<<31))
		case "foreign root":
			req.Signer = f.other
		case "development aaguid":
			req.AAGUID = "appattestdevelop"
		case "wrong nonce":
			req.Nonce = hegel.Draw(ht, hegel.Binary(32, 32))
		case "credentialId":
			req.CredentialID = hegel.Draw(ht, hegel.Binary(0, 40))
		case "assertion signCount 0":
			req.AssertionSignCount = 0
		case "rpIdHash":
			req.RPIDHash = hegel.Draw(ht, hegel.Binary(32, 32))
		case "spki not p256":
			otherKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				ht.Fatal(err)
			}
			spki = spkiOf(ht, &otherKey.PublicKey)
			req.SESPKI, req.AssertionSPKI = spki, spki
		}
		resp, err := f.ca.Attest(req)
		if err != nil {
			ht.Fatal(err)
		}
		var payload []byte
		switch mutation {
		case "authData bit flip":
			payload = applePayload(ht, reencodeApple(ht, resp, flipBit(ht, resp.AuthData)), spki)
		case "assertion bit flip":
			mutated := *resp
			mutated.Assertion = flipAssertionSignature(ht, resp.Assertion)
			payload = applePayload(ht, &mutated, spki)
		case "wrong identifier":
			c.authz.Identifier.Value = hegel.Draw(ht, hegel.FromRegex(`[0-9a-f]{64}`, true)) + "/" + attobj.OIDAppAttest
			payload = applePayload(ht, resp, spki)
		default:
			payload = applePayload(ht, resp, spki)
		}
		if mutation == "assertion signCount 0" {
			// The fixture defaults 0 to 1; force the zero through the codec.
			payload = applePayload(ht, withAssertionSignCount(ht, c, resp, 0), spki)
		}
		v, _ := f.validator(appID, false)
		_, err = v.Validate(ctx, c.acc, c.ch, c.authz, payload)
		if !errors.Is(err, service.ErrBadAttestation) {
			ht.Fatalf("%s: err = %v, want ErrBadAttestation", mutation, err)
		}
	}, hegel.WithTestCases(60))
}

// reencodeApple rebuilds the attestation object with different authData.
func reencodeApple(ht *hegel.T, resp *fakeapple.Response, authData []byte) *fakeapple.Response {
	obj, err := attobj.Decode(resp.AttObj)
	if err != nil {
		ht.Fatal(err)
	}
	st, err := obj.AppleAppAttest()
	if err != nil {
		ht.Fatal(err)
	}
	attObj, err := attobj.EncodeAppleAppAttest(st, authData)
	if err != nil {
		ht.Fatal(err)
	}
	out := *resp
	out.AttObj = attObj
	out.AuthData = authData
	return &out
}

func flipBit(ht *hegel.T, b []byte) []byte {
	bit := hegel.Draw(ht, hegel.Integers(0, len(b)*8-1))
	out := slices.Clone(b)
	out[bit/8] ^= 1 << (bit % 8)
	return out
}

// flipAssertionSignature flips a bit in the assertion's signature or
// authenticator data.
func flipAssertionSignature(ht *hegel.T, assertion []byte) []byte {
	a, err := attobj.DecodeAppleAssertion(assertion)
	if err != nil {
		ht.Fatal(err)
	}
	if hegel.Draw(ht, hegel.Booleans()) {
		a.Signature = flipBit(ht, a.Signature)
	} else {
		a.AuthenticatorData = flipBit(ht, a.AuthenticatorData)
	}
	out, err := attobj.EncodeAppleAssertion(a)
	if err != nil {
		ht.Fatal(err)
	}
	return out
}

// withAssertionSignCount re-signs the assertion with an explicit counter.
func withAssertionSignCount(ht *hegel.T, c *appleCase, resp *fakeapple.Response, count uint32) *fakeapple.Response {
	authData, err := attobj.ParseAuthData(resp.AuthData)
	if err != nil {
		ht.Fatal(err)
	}
	assertionData, err := (&attobj.AuthData{RPIDHash: authData.RPIDHash, SignCount: count}).Encode()
	if err != nil {
		ht.Fatal(err)
	}
	sig, err := fakeapple.Sign(c.appKey, assertionData, attobj.KeyBindingClientDataHash(c.keyAuth, c.seSPKI))
	if err != nil {
		ht.Fatal(err)
	}
	assertion, err := attobj.EncodeAppleAssertion(&attobj.AppleAssertion{Signature: sig, AuthenticatorData: assertionData})
	if err != nil {
		ht.Fatal(err)
	}
	out := *resp
	out.Assertion = assertion
	return &out
}

// A validator without an App ID accepts nothing, and a tpm-typed identifier
// cannot carry an App Attest statement.
func TestAppleConfigurationRejections(t *testing.T) {
	f := loadAppleFixture(t)
	appKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki := spkiOf(t, &seKey.PublicKey)
	resp, err := f.ca.Attest(fakeapple.Request{AppKey: appKey, AppID: "TEAM.app", KeyAuthorization: "t.k", SESPKI: spki})
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := attobj.AppleKeyID(&appKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	acc := domain.Account{ID: "a", Subject: "alice"}
	ch := domain.Challenge{ID: "c", KeyAuthorization: "t.k"}
	authz := domain.Authorization{ID: "z", Identifier: domain.Identifier{
		Type: domain.IdentifierHardwareModule, Value: attobj.AppleIdentifier(keyID).String(),
	}}

	v, _ := f.validator("", false)
	if _, verr := v.Validate(t.Context(), acc, ch, authz, applePayload(t, resp, spki)); !errors.Is(verr, service.ErrBadAttestation) {
		t.Errorf("no app id: err = %v", verr)
	}
	v, _ = f.validator("TEAM.app", false)
	tpmTyped := authz
	tpmTyped.Identifier.Value = attobj.HardwareModule{Serial: attobj.AppleSerial(keyID), HWType: attobj.OIDTPM}.String()
	if _, verr := v.Validate(t.Context(), acc, ch, tpmTyped, applePayload(t, resp, spki)); !errors.Is(verr, service.ErrBadAttestation) {
		t.Errorf("tpm hwType: err = %v", verr)
	}
	res, err := v.Validate(t.Context(), acc, ch, authz, applePayload(t, resp, spki))
	if err != nil || !res.Trusted() {
		t.Errorf("honest case: %v %+v", err, res)
	}
}

func FuzzValidateApplePayload(f *testing.F) {
	fx := loadAppleFixture(f)
	appKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	seKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	spki := spkiOf(f, &seKey.PublicKey)
	resp, err := fx.ca.Attest(fakeapple.Request{AppKey: appKey, AppID: "TEAM.app", KeyAuthorization: "t.k", SESPKI: spki})
	if err != nil {
		f.Fatal(err)
	}
	keyID, err := attobj.AppleKeyID(&appKey.PublicKey)
	if err != nil {
		f.Fatal(err)
	}
	v, _ := fx.validator("TEAM.app", false)
	acc := domain.Account{ID: "a", Subject: "alice"}
	ch := domain.Challenge{ID: "c", KeyAuthorization: "t.k"}
	authz := domain.Authorization{ID: "z", Identifier: domain.Identifier{
		Type: domain.IdentifierHardwareModule, Value: attobj.AppleIdentifier(keyID).String(),
	}}
	f.Add(applePayload(f, resp, spki))
	noBinding, err := json.Marshal(attobj.NewChallengeResponse(resp.AttObj, nil, nil))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(noBinding)
	f.Add([]byte(`{"attObj":"o2NmbXRvYXBwbGUtYXBwYXR0ZXN0Z2F0dFN0bXSg"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := v.Validate(t.Context(), acc, ch, authz, data)
		if err == nil && !bytes.Equal(res.AttestedPub, spki) {
			t.Fatalf("accepted payload attests %x", res.AttestedPub)
		}
	})
}
