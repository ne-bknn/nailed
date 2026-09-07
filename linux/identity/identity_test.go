package identity_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	legacy "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/legacy/tpm2/credactivation"
	"github.com/google/go-tpm/tpm2"
	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/linux/identity"
	"github.com/ne-bknn/nailed/linux/internal/tpmkey"
	"github.com/ne-bknn/nailed/linux/internal/tpmkey/tpmtest"
)

// newManager returns a Manager backed by a fresh software TPM and a temp
// store, plus the opener for tests that provision the TPM directly.
func newManager(t *testing.T) (*identity.Manager, tpmkey.Opener) {
	t.Helper()
	open := tpmtest.Opener(t)
	m, err := identity.OpenWith(t.TempDir(), open)
	if err != nil {
		t.Fatalf("open manager: %v", err)
	}
	return m, open
}

func digest(msg string) []byte {
	h := sha256.Sum256([]byte(msg))
	return h[:]
}

func TestNoAuthGenerateSignVerify(t *testing.T) {
	m, _ := newManager(t)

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
	m, _ := newManager(t)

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
	m, _ := newManager(t)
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

	// Signing and attesting before login must be refused.
	if _, err = m.Sign(digest("x")); !errors.Is(err, identity.ErrLoginRequired) {
		t.Fatalf("sign before login err = %v, want ErrLoginRequired", err)
	}
	if err = m.EnsureAK(); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Attest(context.Background(), "tok.thumb"); !errors.Is(err, identity.ErrLoginRequired) {
		t.Fatalf("attest before login err = %v, want ErrLoginRequired", err)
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
	if _, err = m.Attest(context.Background(), "tok.thumb"); err != nil {
		t.Fatalf("attest after login: %v", err)
	}
}

func TestCSR(t *testing.T) {
	m, _ := newManager(t)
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
	m, _ := newManager(t)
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

	// Cert for a different key is rejected, also as the leaf of a chain.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bad := issueCert(t, &otherKey.PublicKey)
	if err = m.ImportCertificate(bad); err == nil {
		t.Fatal("imported mismatched certificate, want rejection")
	}
	if err = m.ImportChain([][]byte{bad, good}); err == nil {
		t.Fatal("imported chain with a mismatched leaf, want rejection")
	}
	if err = m.ImportChain([][]byte{good, bad}); err != nil {
		t.Fatalf("import chain: %v", err)
	}
	chain, err := m.Chain()
	if err != nil || len(chain) != 2 || !bytes.Equal(chain[0], good) || !bytes.Equal(chain[1], bad) {
		t.Fatalf("chain = %d certs, err %v", len(chain), err)
	}
	st, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !st.HasCertificate || !st.HasChain || st.CertNotAfter.IsZero() || st.CertNotBefore.IsZero() {
		t.Fatalf("status = %+v", st)
	}
	if err := m.DeleteCertificate(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Certificate(); !errors.Is(err, identity.ErrNoCertificate) {
		t.Fatalf("after delete: %v", err)
	}
	if _, err := m.Chain(); !errors.Is(err, identity.ErrNoCertificate) {
		t.Fatalf("chain after delete: %v", err)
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

func TestAKAndHardwareModule(t *testing.T) {
	m, _ := newManager(t)
	if _, err := m.AKPublicArea(); !errors.Is(err, identity.ErrNoAK) {
		t.Fatalf("AKPublicArea without AK: %v", err)
	}
	if err := m.EnsureAK(); err != nil {
		t.Fatalf("EnsureAK: %v", err)
	}
	area, err := m.AKPublicArea()
	if err != nil {
		t.Fatal(err)
	}
	// EnsureAK is idempotent: the same AK stays.
	if err = m.EnsureAK(); err != nil {
		t.Fatal(err)
	}
	if again, _ := m.AKPublicArea(); !bytes.Equal(again, area) {
		t.Fatal("EnsureAK replaced the AK")
	}
	hm, err := m.HardwareModule()
	if err != nil {
		t.Fatal(err)
	}
	if want := attobj.TPMIdentifier(area); hm != want {
		t.Fatalf("HardwareModule = %v, want %v", hm, want)
	}
	if hm.HWType != attobj.OIDTPM {
		t.Fatalf("hwType = %q", hm.HWType)
	}
	st, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !st.HasAK || st.HardwareModule != hm.String() || st.HasIdentity {
		t.Fatalf("status = %+v", st)
	}
}

// TestGenerateSemantics encodes the record lifetimes: a new identity drops
// the certificate, chain, AK and device registration but keeps the ACME
// account; Delete drops everything.
func TestGenerateSemantics(t *testing.T) {
	m, _ := newManager(t)
	if err := m.Generate(identity.GenerateOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureAK(); err != nil {
		t.Fatal(err)
	}
	pub, _ := m.PublicKey()
	if err := m.ImportChain([][]byte{issueCert(t, pub)}); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveDevice(identity.Device{HardwareModule: "s/1.3.6.1.4.1.64266.2.1", DeviceID: "d", RAURL: "ra"}); err != nil {
		t.Fatal(err)
	}
	acctKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := m.SaveAccount(identity.Account{URL: "https://ra/acct/1", Directory: "https://ra/dir"}, acctKey); err != nil {
		t.Fatal(err)
	}
	st, _ := m.Status()
	if !st.HasIdentity || !st.HasCertificate || !st.HasChain || !st.HasAK || !st.HasDevice || !st.HasAccount {
		t.Fatalf("status before regenerate = %+v", st)
	}
	if st.Device.DeviceID != "d" || st.Account.URL != "https://ra/acct/1" {
		t.Fatalf("status records = %+v", st)
	}

	if err := m.Generate(identity.GenerateOpts{Force: true}); err != nil {
		t.Fatal(err)
	}
	st, _ = m.Status()
	if !st.HasIdentity || st.HasCertificate || st.HasChain || st.HasAK || st.HasDevice {
		t.Fatalf("status after regenerate = %+v", st)
	}
	if !st.HasAccount {
		t.Fatal("regenerate dropped the ACME account")
	}
	if _, err := m.Device(); !errors.Is(err, identity.ErrNoDevice) {
		t.Fatalf("Device after regenerate: %v", err)
	}
	a, key, err := m.Account()
	if err != nil || a.URL != "https://ra/acct/1" || !key.Public().(*ecdsa.PublicKey).Equal(&acctKey.PublicKey) {
		t.Fatalf("Account after regenerate: %+v %v", a, err)
	}

	if err := m.Delete(false); err != nil {
		t.Fatal(err)
	}
	st, _ = m.Status()
	if st.HasIdentity || st.HasAccount || st.HasAK || st.HasDevice || st.HasCertificate {
		t.Fatalf("status after delete = %+v", st)
	}
	if _, _, err := m.Account(); !errors.Is(err, identity.ErrNoAccount) {
		t.Fatalf("Account after delete: %v", err)
	}
	if err := m.Delete(false); !errors.Is(err, identity.ErrNoIdentity) {
		t.Fatalf("second delete: %v", err)
	}
	if err := m.Delete(true); err != nil {
		t.Fatalf("forced delete: %v", err)
	}
}

func TestEKAndActivateCredential(t *testing.T) {
	m, open := newManager(t)
	if err := m.EnsureAK(); err != nil {
		t.Fatal(err)
	}
	ekPub, der, _ := tpmtest.ProvisionEKCertificate(t, open, tpmkey.EKRSA)

	gotDER, gotPub, kind, err := m.EKCertificate()
	if err != nil {
		t.Fatalf("EKCertificate: %v", err)
	}
	if !bytes.Equal(gotDER, der) || kind != tpmkey.EKRSA {
		t.Fatalf("EKCertificate: %d bytes, kind %v", len(gotDER), kind)
	}
	if !gotPub.(*rsa.PublicKey).Equal(ekPub) {
		t.Fatal("EK public key differs from the provisioned one")
	}

	// The RA side of registration (docs/ATTESTATION.md §3).
	area, _ := m.AKPublicArea()
	pubArea, err := tpm2.Unmarshal[tpm2.TPMTPublic](area)
	if err != nil {
		t.Fatal(err)
	}
	name, err := tpm2.ObjectName(pubArea)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	blob, encSecret, err := credactivation.Generate(
		&legacy.HashValue{Alg: legacy.AlgSHA256, Value: name.Buffer[2:]}, ekPub, 16, secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.ActivateCredential(kind, blob, encSecret)
	if err != nil {
		t.Fatalf("ActivateCredential: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("secret %x != %x", got, secret)
	}
}

// verifyAttestation replays the RA's checks on a Manager.Attest response.
func verifyAttestation(tb testing.TB, m *identity.Manager, resp attobj.ChallengeResponse, keyAuth string) {
	tb.Helper()
	payload, err := json.Marshal(resp)
	if err != nil {
		tb.Fatal(err)
	}
	dec, err := attobj.ParseChallengeResponse(payload)
	if err != nil {
		tb.Fatalf("parse response: %v", err)
	}
	if dec.KeyBindingSPKI != nil || dec.KeyBindingAssertion != nil {
		tb.Fatal("tpm response carries a key binding")
	}
	st, err := dec.Object.TPM()
	if err != nil {
		tb.Fatalf("tpm statement: %v", err)
	}
	if st.Alg != attobj.AlgES256 || len(st.X5c) != 0 || len(dec.Object.AuthData) != 0 {
		tb.Fatalf("statement alg=%d x5c=%d authData=%d", st.Alg, len(st.X5c), len(dec.Object.AuthData))
	}
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](st.CertInfo)
	if err != nil {
		tb.Fatal(err)
	}
	if !bytes.Equal(attest.ExtraData.Buffer, attobj.KeyAuthorizationHash(keyAuth)) {
		tb.Fatal("extraData != SHA-256(keyAuthorization)")
	}
	certify, err := attest.Attested.Certify()
	if err != nil {
		tb.Fatal(err)
	}
	pubArea, err := tpm2.Unmarshal[tpm2.TPMTPublic](st.PubArea)
	if err != nil {
		tb.Fatal(err)
	}
	name, _ := tpm2.ObjectName(pubArea)
	if !bytes.Equal(certify.Name.Buffer, name.Buffer) {
		tb.Fatal("attested name != Name(pubArea)")
	}
	leafPub, _ := m.PublicKey()
	attested, _ := tpm2.Pub(*pubArea)
	if !attested.(*ecdsa.PublicKey).Equal(leafPub) {
		tb.Fatal("attested key is not the identity key")
	}
	// The signer is the registered AK: the one HardwareModule derives from.
	area, _ := m.AKPublicArea()
	akArea, _ := tpm2.Unmarshal[tpm2.TPMTPublic](area)
	akPub, _ := tpm2.Pub(*akArea)
	sum := sha256.Sum256(st.CertInfo)
	if !ecdsa.VerifyASN1(akPub.(*ecdsa.PublicKey), sum[:], st.Sig) {
		tb.Fatal("signature does not verify under the AK")
	}
}

func TestAttest(t *testing.T) {
	m, _ := newManager(t)
	if _, err := m.Attest(context.Background(), "x"); !errors.Is(err, identity.ErrNoIdentity) {
		t.Fatalf("attest without identity: %v", err)
	}
	if err := m.Generate(identity.GenerateOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Attest(context.Background(), "x"); !errors.Is(err, identity.ErrNoAK) {
		t.Fatalf("attest without AK: %v", err)
	}
	if err := m.EnsureAK(); err != nil {
		t.Fatal(err)
	}
	hegel.Test(t, func(ht *hegel.T) {
		keyAuth := hegel.Draw(ht, hegel.Text().MinSize(1).MaxSize(100))
		resp, err := m.Attest(context.Background(), keyAuth)
		if err != nil {
			ht.Fatalf("Attest: %v", err)
		}
		verifyAttestation(ht, m, resp, keyAuth)
	}, hegel.WithTestCases(10))
}
