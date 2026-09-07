package tpmsim_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/attest"
	"github.com/ne-bknn/nailed/ra/internal/testutil/tpmsim"
)

// The fixture must produce exactly what the RA verifies: a Certify the
// attest package accepts, an EK certificate that chains under the TCG
// critical-SAN relaxation, a credential activation round trip, and a leaf
// that signs CSRs.
func TestDeviceEndToEnd(t *testing.T) {
	dev, err := tpmsim.New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = dev.Close() })

	t.Run("certify verifies", func(t *testing.T) {
		keyAuth := "token.thumbprint"
		certInfo, sig, err := dev.Certify(attobj.KeyAuthorizationHash(keyAuth))
		if err != nil {
			t.Fatal(err)
		}
		info, err := attest.ParseCertify(certInfo)
		if err != nil {
			t.Fatalf("ParseCertify: %v", err)
		}
		if !bytes.Equal(info.ExtraData, attobj.KeyAuthorizationHash(keyAuth)) {
			t.Error("extraData != qualifyingData")
		}
		leaf, err := attest.ParsePublic(dev.Leaf.PubArea)
		if err != nil {
			t.Fatalf("ParsePublic: %v", err)
		}
		name, err := attest.Name(dev.Leaf.PubArea, leaf.NameAlg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(name, info.AttestedName) || !bytes.Equal(name, dev.Leaf.Name.Buffer) {
			t.Error("attested name != Name(pubArea)")
		}
		if aerr := attest.CheckLeafAttributes(leaf.ObjectAttributes); aerr != nil {
			t.Error(aerr)
		}
		akPub, err := attest.ParsePublic(dev.AK.PubArea)
		if err != nil {
			t.Fatal(err)
		}
		if aerr := attest.CheckAKAttributes(akPub.ObjectAttributes); aerr != nil {
			t.Error(aerr)
		}
		akKey, err := attest.PublicKey(akPub)
		if err != nil {
			t.Fatal(err)
		}
		if err := attest.VerifyCertifySignature(attobj.AlgES256, akKey, certInfo, sig); err != nil {
			t.Errorf("VerifyCertifySignature: %v", err)
		}
	})

	t.Run("ek certificate and credential activation", func(t *testing.T) {
		vendor, err := tpmsim.NewVendorCA("nailed Test TPM Vendor")
		if err != nil {
			t.Fatal(err)
		}
		ekPub, err := dev.EK.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		ekCertDER, err := vendor.IssueEKCert(ekPub)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(vendor.Cert)
		ekCert, err := attest.VerifyEKCert(ekCertDER, roots, time.Now())
		if err != nil {
			t.Fatalf("VerifyEKCert: %v", err)
		}
		// The critical SAN is what the relaxation exists for: a plain parse
		// must report it unhandled.
		plain, err := x509.ParseCertificate(ekCertDER)
		if err != nil {
			t.Fatal(err)
		}
		if len(plain.UnhandledCriticalExtensions) != 1 {
			t.Errorf("unhandled critical extensions = %v, want the SAN", plain.UnhandledCriticalExtensions)
		}

		secret := make([]byte, 32)
		if _, rerr := rand.Read(secret); rerr != nil {
			t.Fatal(rerr)
		}
		blob, enc, err := attest.MakeCredential(&dev.AK.Public, ekCert.PublicKey, secret)
		if err != nil {
			t.Fatalf("MakeCredential: %v", err)
		}
		got, err := dev.ActivateCredential(blob, enc)
		if err != nil {
			t.Fatalf("ActivateCredential: %v", err)
		}
		if !bytes.Equal(got, secret) {
			t.Errorf("activated secret %x != %x", got, secret)
		}
	})

	t.Run("leaf signs a csr", func(t *testing.T) {
		signer, err := dev.Signer()
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "leaf"},
		}, signer)
		if err != nil {
			t.Fatalf("CreateCertificateRequest: %v", err)
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			t.Fatal(err)
		}
		if serr := csr.CheckSignature(); serr != nil {
			t.Errorf("csr signature: %v", serr)
		}
		leaf, err := attest.ParsePublic(dev.Leaf.PubArea)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := attest.SPKI(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(spki, csr.RawSubjectPublicKeyInfo) {
			t.Error("csr SPKI != attested SPKI")
		}
		pub, ok := signer.Public().(*ecdsa.PublicKey)
		if !ok || !pub.Equal(csr.PublicKey) {
			t.Error("signer public key != csr key")
		}
		digest := sha256.Sum256([]byte("hello"))
		sig, err := signer.Sign(rand.Reader, digest[:], nil)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Error("leaf signature does not verify")
		}
	})
}
