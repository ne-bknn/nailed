package attest_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/attest"
	"github.com/ne-bknn/nailed/ra/internal/testutil/fakeapple"
)

func TestAAGUID(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		label := hegel.Draw(ht, hegel.Text().Codec("ascii").MaxSize(16))
		dev := hegel.Draw(ht, hegel.Booleans())
		err := attest.CheckAAGUID(attest.AAGUID(label), dev)
		want := label == attest.AppleAAGUIDProduction || (dev && label == attest.AppleAAGUIDDevelopment)
		if (err == nil) != want {
			ht.Fatalf("CheckAAGUID(%q, dev=%v) = %v, want accepted=%v", label, dev, err, want)
		}
	})
}

// ParseCertify refuses anything whose fixed header is not a TPM2_Certify
// attestation before the reflective decoder sees it.
func TestParseCertifyHeader(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		raw := hegel.Draw(ht, hegel.Binary(0, 64))
		_, err := attest.ParseCertify(raw)
		if len(raw) < 6 {
			if err == nil {
				ht.Fatal("short certInfo accepted")
			}
			return
		}
		magicOK := binary.BigEndian.Uint32(raw) == 0xff544347
		typeOK := binary.BigEndian.Uint16(raw[4:]) == 0x8017
		if (!magicOK || !typeOK) && err == nil {
			ht.Fatalf("certInfo %x accepted with bad header", raw)
		}
	})
}

// The Apple nonce extension round-trips through a synthetic credCert, and
// the assertion signature verifies exactly for the nonce it was made over.
func TestAppleChainNonceAndSignature(t *testing.T) {
	ca, err := fakeapple.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	other, err := fakeapple.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Root)

	hegel.Test(t, func(ht *hegel.T) {
		appKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			ht.Fatal(err)
		}
		keyAuth := hegel.Draw(ht, hegel.Text().MaxSize(80))
		appID := hegel.Draw(ht, hegel.Text().Codec("ascii").MinSize(1).MaxSize(40))
		resp, err := ca.Attest(fakeapple.Request{AppKey: appKey, AppID: appID, KeyAuthorization: keyAuth})
		if err != nil {
			ht.Fatal(err)
		}
		obj, err := attobj.Decode(resp.AttObj)
		if err != nil {
			ht.Fatal(err)
		}
		st, err := obj.AppleAppAttest()
		if err != nil {
			ht.Fatal(err)
		}
		credCert, key, err := attest.VerifyAppleChain(st.X5c, roots, time.Now())
		if err != nil {
			ht.Fatalf("VerifyAppleChain: %v", err)
		}
		if !key.Equal(&appKey.PublicKey) {
			ht.Fatal("credCert key != app key")
		}
		nonce, err := attest.AppleNonceExtension(credCert)
		if err != nil {
			ht.Fatalf("AppleNonceExtension: %v", err)
		}
		want := attobj.AppleNonce(obj.AuthData, attobj.KeyAuthorizationHash(keyAuth))
		if !bytes.Equal(nonce, want) {
			ht.Fatalf("nonce %x != %x", nonce, want)
		}
		otherRoots := x509.NewCertPool()
		otherRoots.AddCert(other.Root)
		if _, _, verr := attest.VerifyAppleChain(st.X5c, otherRoots, time.Now()); verr == nil {
			ht.Fatal("chain verified to a foreign root")
		}

		// Assertion signatures: valid for the exact nonce, invalid for any
		// other message.
		authData := hegel.Draw(ht, hegel.Binary(37, 64))
		clientDataHash := sha256.Sum256([]byte(keyAuth))
		sig, err := fakeapple.Sign(appKey, authData, clientDataHash[:])
		if err != nil {
			ht.Fatal(err)
		}
		if err := attest.VerifyAppleSignature(&appKey.PublicKey, attobj.AppleNonce(authData, clientDataHash[:]), sig); err != nil {
			ht.Fatalf("VerifyAppleSignature: %v", err)
		}
		otherNonce := hegel.Draw(ht, hegel.Binary(32, 32))
		if bytes.Equal(otherNonce, attobj.AppleNonce(authData, clientDataHash[:])) {
			return
		}
		if err := attest.VerifyAppleSignature(&appKey.PublicKey, otherNonce, sig); err == nil {
			ht.Fatal("signature verified for a different nonce")
		}
	})
}

func FuzzParsePublic(f *testing.F) {
	f.Add([]byte{0x00, 0x23, 0x00, 0x0b})
	f.Fuzz(func(_ *testing.T, data []byte) {
		if pub, err := attest.ParsePublic(data); err == nil {
			_, _ = attest.SPKI(pub)
			_, _ = attest.Name(data, pub.NameAlg)
		}
	})
}

func FuzzParseCertify(f *testing.F) {
	f.Add([]byte{0xff, 0x54, 0x43, 0x47, 0x80, 0x17})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = attest.ParseCertify(data)
	})
}
