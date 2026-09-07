package identity_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/ne-bknn/nailed/linux/identity"
	"github.com/ne-bknn/nailed/linux/internal/tpmkey"
)

// nopCloser keeps the shared simulator alive across the per-call opens that the
// production code performs against a real device.
type nopCloser struct{ transport.TPMCloser }

func (nopCloser) Close() error { return nil }

// newManager returns a Manager backed by a fresh software TPM and a temp store.
func newManager(t *testing.T) *identity.Manager {
	t.Helper()
	sim, err := simulator.Get()
	if err != nil {
		t.Fatalf("get simulator: %v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })
	tpm := transport.FromReadWriteCloser(sim)
	open := func() (transport.TPMCloser, error) { return nopCloser{tpm}, nil }

	m, err := identity.OpenWith(t.TempDir(), open)
	if err != nil {
		t.Fatalf("open manager: %v", err)
	}
	return m
}

func digest(msg string) []byte {
	h := sha256.Sum256([]byte(msg))
	return h[:]
}

func TestNoAuthGenerateSignVerify(t *testing.T) {
	m := newManager(t)

	if err := m.Generate(identity.GenerateOpts{}); err != nil {
		t.Fatalf("generate: %v", err)
	}

	kt, err := m.KeyType()
	if err != nil {
		t.Fatalf("keytype: %v", err)
	}
	if kt != identity.NoAuth {
		t.Fatalf("keytype = %v, want NoAuth", kt)
	}

	pub, err := m.PublicKey()
	if err != nil {
		t.Fatalf("publickey: %v", err)
	}
	if pub.Curve != elliptic.P256() {
		t.Fatalf("curve = %v, want P-256", pub.Curve.Params().Name)
	}

	d := digest("hello tpm")
	sig, err := m.Sign(d)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !ecdsa.VerifyASN1(pub, d, sig) {
		t.Fatal("signature did not verify against public key")
	}
}

func TestGenerateExistsAndForce(t *testing.T) {
	m := newManager(t)

	if err := m.Generate(identity.GenerateOpts{}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if err := m.Generate(identity.GenerateOpts{}); !errors.Is(err, identity.ErrIdentityExists) {
		t.Fatalf("second generate err = %v, want ErrIdentityExists", err)
	}
	if err := m.Generate(identity.GenerateOpts{Force: true}); err != nil {
		t.Fatalf("force generate: %v", err)
	}
}

func TestPINGatingAndLogin(t *testing.T) {
	m := newManager(t)
	pin := []byte("1234")

	if err := m.Generate(identity.GenerateOpts{PIN: pin}); err != nil {
		t.Fatalf("generate: %v", err)
	}

	kt, err := m.KeyType()
	if err != nil {
		t.Fatalf("keytype: %v", err)
	}
	if kt != identity.PIN {
		t.Fatalf("keytype = %v, want PIN", kt)
	}

	// Signing before login must be refused.
	if _, err = m.Sign(digest("x")); !errors.Is(err, identity.ErrLoginRequired) {
		t.Fatalf("sign before login err = %v, want ErrLoginRequired", err)
	}

	// Wrong PIN must fail.
	if err = m.Login([]byte("0000")); err == nil {
		t.Fatal("login with wrong PIN succeeded, want failure")
	}

	// Correct PIN unlocks signing.
	if err = m.Login(pin); err != nil {
		t.Fatalf("login: %v", err)
	}

	pub, err := m.PublicKey()
	if err != nil {
		t.Fatalf("publickey: %v", err)
	}
	d := digest("after login")
	sig, err := m.Sign(d)
	if err != nil {
		t.Fatalf("sign after login: %v", err)
	}
	if !ecdsa.VerifyASN1(pub, d, sig) {
		t.Fatal("signature did not verify")
	}
}

func TestCSR(t *testing.T) {
	m := newManager(t)
	if err := m.Generate(identity.GenerateOpts{}); err != nil {
		t.Fatalf("generate: %v", err)
	}

	der, err := m.CSR("nailed-test")
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("csr signature invalid: %v", err)
	}
	if csr.Subject.CommonName != "nailed-test" {
		t.Fatalf("CN = %q, want nailed-test", csr.Subject.CommonName)
	}
}

func TestImportCertificate(t *testing.T) {
	m := newManager(t)
	if err := m.Generate(identity.GenerateOpts{}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	pub, err := m.PublicKey()
	if err != nil {
		t.Fatalf("publickey: %v", err)
	}

	// Matching cert (CA-issued for the TPM public key) is accepted.
	good := issueCert(t, pub)
	if err = m.ImportCertificate(good); err != nil {
		t.Fatalf("import matching cert: %v", err)
	}
	got, err := m.Certificate()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	if !bytes.Equal(got, good) {
		t.Fatal("stored certificate differs from imported DER")
	}

	// Cert for a different key is rejected.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bad := issueCert(t, &otherKey.PublicKey)
	if err := m.ImportCertificate(bad); err == nil {
		t.Fatal("imported mismatched certificate, want rejection")
	}
}

// issueCert mints a certificate for subjectPub, signed by a throwaway CA.
func issueCert(t *testing.T, subjectPub *ecdsa.PublicKey) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nailed-leaf"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, subjectPub, caKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return der
}

var _ = tpmkey.DefaultDevice // keep tpmkey import meaningful for opener typing
