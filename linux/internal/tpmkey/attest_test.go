package tpmkey_test

import (
	"bytes"
	"crypto"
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

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	legacy "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/legacy/tpm2/credactivation"
	"github.com/google/go-tpm/tpm2"
	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/linux/internal/tpmkey"
	"github.com/ne-bknn/nailed/linux/internal/tpmkey/tpmtest"
)

// ekPublic derives the simulator's EK of the given kind the way a real TPM
// vendor would have when issuing its certificate.
func ekPublic(t *testing.T, open tpmkey.Opener, kind tpmkey.EKKind) crypto.PublicKey {
	t.Helper()
	tpm, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tpm.Close() }()
	tmpl := tpm2.RSAEKTemplate
	if kind == tpmkey.EKECC {
		tmpl = tpm2.ECCEKTemplate
	}
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(tmpl),
	}.Execute(tpm)
	if err != nil {
		t.Fatalf("create ek: %v", err)
	}
	defer func() { _, _ = tpm2.FlushContext{FlushHandle: rsp.ObjectHandle}.Execute(tpm) }()
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		t.Fatal(err)
	}
	key, err := tpm2.Pub(*pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// issueEKCert mints an EK certificate for ekPub under a throwaway vendor root.
func issueEKCert(t *testing.T, ekPub crypto.PublicKey) []byte {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test TPM Vendor Root"},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(1<<31, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(0x1234),
		Subject:      pkix.Name{CommonName: "Test TPM EK"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, ekPub, rootKey)
	if err != nil {
		t.Fatalf("issue ek cert: %v", err)
	}
	return der
}

// defineEKCertNV writes der (plus padding zero bytes) into the EK
// certificate index for kind, as a TPM vendor provisions it.
func defineEKCertNV(t *testing.T, open tpmkey.Opener, kind tpmkey.EKKind, der []byte, padding int) {
	t.Helper()
	tpm, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tpm.Close() }()

	index := tpm2.TPMHandle(0x01C00002)
	if kind == tpmkey.EKECC {
		index = tpm2.TPMHandle(0x01C0000A)
	}
	data := append(bytes.Clone(der), make([]byte, padding)...)
	if _, err = (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: index,
			NameAlg: tpm2.TPMAlgSHA256,
			Attributes: tpm2.TPMANV{
				OwnerWrite: true, OwnerRead: true, AuthRead: true, NoDA: true, NT: tpm2.TPMNTOrdinary,
			},
			DataSize: uint16(len(data)),
		}),
	}).Execute(tpm); err != nil {
		t.Fatalf("nv define: %v", err)
	}
	pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tpm)
	if err != nil {
		t.Fatal(err)
	}
	const chunk = 256
	for off := 0; off < len(data); off += chunk {
		end := min(off+chunk, len(data))
		if _, err := (tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: pub.NVName},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data[off:end]},
			Offset:     uint16(off),
		}).Execute(tpm); err != nil {
			t.Fatalf("nv write at %d: %v", off, err)
		}
	}
}

func TestCreateAKAttributes(t *testing.T) {
	open := tpmtest.Opener(t)
	akPEM, err := tpmkey.CreateAK(open)
	if err != nil {
		t.Fatalf("CreateAK: %v", err)
	}
	area, err := tpmkey.AKPublicArea(akPEM)
	if err != nil {
		t.Fatalf("AKPublicArea: %v", err)
	}
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](area)
	if err != nil {
		t.Fatalf("ak public area does not parse: %v", err)
	}
	a := pub.ObjectAttributes
	if !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin || !a.UserWithAuth || !a.Restricted || !a.SignEncrypt {
		t.Fatalf("attributes = %+v, want fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|sign", a)
	}
	if a.Decrypt || a.AdminWithPolicy {
		t.Fatalf("attributes = %+v: decrypt/adminWithPolicy must be clear", a)
	}
	if pub.Type != tpm2.TPMAlgECC || pub.NameAlg != tpm2.TPMAlgSHA256 {
		t.Fatalf("type %v nameAlg %v", pub.Type, pub.NameAlg)
	}
	parms, err := pub.Parameters.ECCDetail()
	if err != nil {
		t.Fatal(err)
	}
	if parms.CurveID != tpm2.TPMECCNistP256 || parms.Scheme.Scheme != tpm2.TPMAlgECDSA || parms.Symmetric.Algorithm != tpm2.TPMAlgNull {
		t.Fatalf("parms = %+v", parms)
	}
	hash, err := parms.Scheme.Details.ECDSA()
	if err != nil || hash.HashAlg != tpm2.TPMAlgSHA256 {
		t.Fatalf("scheme hash = %v (%v)", hash, err)
	}
	// The identifier the RA registers derives from exactly these bytes.
	if err = attobj.TPMIdentifier(area).Validate(); err != nil {
		t.Fatal(err)
	}
	key, err := keyfile.Decode(akPEM)
	if err != nil || key.HasAuth() || key.Parent != tpm2.TPMRHOwner {
		t.Fatalf("ak blob: err=%v auth=%v parent=%x", err, key.HasAuth(), key.Parent)
	}
	if _, err = tpmkey.AKPublicArea([]byte("garbage")); err == nil {
		t.Fatal("garbage decoded")
	}
	// Two AKs on the same TPM are distinct keys.
	akPEM2, err := tpmkey.CreateAK(open)
	if err != nil {
		t.Fatal(err)
	}
	if area2, _ := tpmkey.AKPublicArea(akPEM2); bytes.Equal(area, area2) {
		t.Fatal("CreateAK returned the same key twice")
	}
}

func TestEKCertificate(t *testing.T) {
	for _, kind := range []tpmkey.EKKind{tpmkey.EKRSA, tpmkey.EKECC} {
		t.Run(kind.String(), func(t *testing.T) {
			open := tpmtest.Opener(t)
			if _, _, _, err := tpmkey.EKCertificate(open); err == nil {
				t.Fatal("EKCertificate succeeded without an NV certificate")
			}
			ekPub := ekPublic(t, open, kind)
			der := issueEKCert(t, ekPub)
			defineEKCertNV(t, open, kind, der, 37)

			got, gotPub, gotKind, err := tpmkey.EKCertificate(open)
			if err != nil {
				t.Fatalf("EKCertificate: %v", err)
			}
			if !bytes.Equal(got, der) {
				t.Fatalf("certificate differs from what was written (%d vs %d bytes)", len(got), len(der))
			}
			if gotKind != kind {
				t.Fatalf("kind = %v, want %v", gotKind, kind)
			}
			if !gotPub.(interface{ Equal(crypto.PublicKey) bool }).Equal(ekPub) {
				t.Fatal("EK public key differs")
			}
		})
	}
}

func TestEKCertificateRejectsForeignKey(t *testing.T) {
	open := tpmtest.Opener(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	defineEKCertNV(t, open, tpmkey.EKECC, issueEKCert(t, &other.PublicKey), 0)
	if _, _, _, err := tpmkey.EKCertificate(open); err == nil {
		t.Fatal("certificate for a foreign key accepted")
	}
}

// akName returns the AK's TPM name digest (without the algorithm prefix),
// which is what the RA feeds credactivation.Generate.
func akName(t *testing.T, akPEM []byte) *legacy.HashValue {
	t.Helper()
	area, err := tpmkey.AKPublicArea(akPEM)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](area)
	if err != nil {
		t.Fatal(err)
	}
	name, err := tpm2.ObjectName(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &legacy.HashValue{Alg: legacy.AlgSHA256, Value: name.Buffer[2:]}
}

// TestActivateCredentialRoundTrip: what the RA wraps with
// credactivation.Generate for this EK and AK name, the TPM unwraps — for
// any secret up to the digest size and both EK kinds.
func TestActivateCredentialRoundTrip(t *testing.T) {
	open := tpmtest.Opener(t)
	akPEM, err := tpmkey.CreateAK(open)
	if err != nil {
		t.Fatal(err)
	}
	name := akName(t, akPEM)
	eks := map[tpmkey.EKKind]crypto.PublicKey{
		tpmkey.EKRSA: ekPublic(t, open, tpmkey.EKRSA),
		tpmkey.EKECC: ekPublic(t, open, tpmkey.EKECC),
	}
	hegel.Test(t, func(ht *hegel.T) {
		kind := hegel.Draw(ht, hegel.SampledFrom([]tpmkey.EKKind{tpmkey.EKRSA, tpmkey.EKECC}))
		secret := hegel.Draw(ht, hegel.Binary(1, 32))
		blob, encSecret, err := credactivation.Generate(name, eks[kind], 16, secret)
		if err != nil {
			ht.Fatalf("Generate: %v", err)
		}
		got, err := tpmkey.ActivateCredential(open, akPEM, kind, blob, encSecret)
		if err != nil {
			ht.Fatalf("ActivateCredential(%v): %v", kind, err)
		}
		if !bytes.Equal(got, secret) {
			ht.Fatalf("secret %x, want %x", got, secret)
		}
	}, hegel.WithTestCases(12))
}

func TestActivateCredentialRejectsWrongAK(t *testing.T) {
	open := tpmtest.Opener(t)
	akPEM, _ := tpmkey.CreateAK(open)
	otherPEM, _ := tpmkey.CreateAK(open)
	ekPub := ekPublic(t, open, tpmkey.EKECC)
	blob, encSecret, err := credactivation.Generate(akName(t, otherPEM), ekPub, 16, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tpmkey.ActivateCredential(open, akPEM, tpmkey.EKECC, blob, encSecret); err == nil {
		t.Fatal("credential made for another AK activated")
	}
	// Blobs without the TPM2B prefix are refused before touching the TPM.
	if _, err := tpmkey.ActivateCredential(open, akPEM, tpmkey.EKECC, blob[2:], encSecret); err == nil {
		t.Fatal("blob without size prefix accepted")
	}
	if _, err := tpmkey.ActivateCredential(open, akPEM, tpmkey.EKECC, blob, encSecret[:len(encSecret)-1]); err == nil {
		t.Fatal("truncated secret accepted")
	}
}

// verifyCertify is the local stand-in for the RA's tpm statement checks
// (docs/ATTESTATION.md §1.1): magic, type, extraData, attested name, the
// signature under the AK, and the attested key being the leaf.
func verifyCertify(res *tpmkey.CertifyResult, akPub, leafPub *ecdsa.PublicKey, qd []byte) error {
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](res.CertInfo)
	if err != nil {
		return err
	}
	if attest.Magic != tpm2.TPMGeneratedValue {
		return errors.New("bad magic")
	}
	if attest.Type != tpm2.TPMSTAttestCertify {
		return errors.New("not a certify attestation")
	}
	if !bytes.Equal(attest.ExtraData.Buffer, qd) {
		return errors.New("extraData != qualifyingData")
	}
	certify, err := attest.Attested.Certify()
	if err != nil {
		return err
	}
	pubArea, err := tpm2.Unmarshal[tpm2.TPMTPublic](res.PubArea)
	if err != nil {
		return err
	}
	name, err := tpm2.ObjectName(pubArea)
	if err != nil {
		return err
	}
	if !bytes.Equal(certify.Name.Buffer, name.Buffer) {
		return errors.New("attested name != Name(pubArea)")
	}
	attested, err := tpm2.Pub(*pubArea)
	if err != nil {
		return err
	}
	if !attested.(*ecdsa.PublicKey).Equal(leafPub) {
		return errors.New("attested key is not the leaf")
	}
	digest := sha256.Sum256(res.CertInfo)
	if !ecdsa.VerifyASN1(akPub, digest[:], res.Sig) {
		return errors.New("signature does not verify under the AK")
	}
	return nil
}

// TestCertifyProperty: for any key authorization the certify object
// verifies locally with extraData == SHA-256(keyAuthorization), survives
// the attobj codec, and no single-bit flip in any of its parts does.
func TestCertifyProperty(t *testing.T) {
	open := tpmtest.Opener(t)
	pin := []byte("1234")
	leafPIN, err := tpmkey.Create(open, pin)
	if err != nil {
		t.Fatal(err)
	}
	leafNoAuth, err := tpmkey.Create(open, nil)
	if err != nil {
		t.Fatal(err)
	}
	akPEM, err := tpmkey.CreateAK(open)
	if err != nil {
		t.Fatal(err)
	}
	akPubAny, err := tpmkey.AKPublicKey(akPEM)
	if err != nil {
		t.Fatal(err)
	}
	akPub := akPubAny.(*ecdsa.PublicKey)

	hegel.Test(t, func(ht *hegel.T) {
		keyAuth := hegel.Draw(ht, hegel.Text().MinSize(0).MaxSize(120))
		qd := attobj.KeyAuthorizationHash(keyAuth)
		leafPEM, auth := leafNoAuth, []byte(nil)
		if hegel.Draw(ht, hegel.Booleans()) {
			leafPEM, auth = leafPIN, pin
		}
		leafPub, err := tpmkey.PublicKey(leafPEM)
		if err != nil {
			ht.Fatal(err)
		}
		res, err := tpmkey.Certify(open, leafPEM, auth, akPEM, qd)
		if err != nil {
			ht.Fatalf("Certify: %v", err)
		}
		if err = verifyCertify(res, akPub, leafPub, qd); err != nil {
			ht.Fatalf("verify: %v", err)
		}

		// Round trip through the wire codec.
		obj, err := attobj.EncodeTPM(&attobj.TPMStatement{
			Version: attobj.TPMVersion, Alg: attobj.AlgES256,
			Sig: res.Sig, CertInfo: res.CertInfo, PubArea: res.PubArea,
		})
		if err != nil {
			ht.Fatal(err)
		}
		decoded, err := attobj.Decode(obj)
		if err != nil {
			ht.Fatal(err)
		}
		st, err := decoded.TPM()
		if err != nil {
			ht.Fatal(err)
		}
		if !bytes.Equal(st.Sig, res.Sig) || !bytes.Equal(st.CertInfo, res.CertInfo) || !bytes.Equal(st.PubArea, res.PubArea) {
			ht.Fatal("codec round trip changed the statement")
		}

		// Any single-bit flip breaks the verification.
		parts := []*[]byte{&res.CertInfo, &res.Sig, &res.PubArea}
		which := hegel.Draw(ht, hegel.Integers(0, len(parts)-1))
		flipped := bytes.Clone(*parts[which])
		bit := hegel.Draw(ht, hegel.Integers(0, len(flipped)*8-1))
		flipped[bit/8] ^= 1 << (bit % 8)
		mutated := *res
		switch which {
		case 0:
			mutated.CertInfo = flipped
		case 1:
			mutated.Sig = flipped
		default:
			mutated.PubArea = flipped
		}
		if err := verifyCertify(&mutated, akPub, leafPub, qd); err == nil {
			ht.Fatalf("bit %d of part %d flipped and the object still verifies", bit, which)
		}
		// A different key authorization does not verify either.
		if err := verifyCertify(res, akPub, leafPub, attobj.KeyAuthorizationHash(keyAuth+"x")); err == nil {
			ht.Fatal("verified against another key authorization")
		}
	}, hegel.WithTestCases(40))
}

func TestCertifyWrongPIN(t *testing.T) {
	open := tpmtest.Opener(t)
	leafPEM, _ := tpmkey.Create(open, []byte("1234"))
	akPEM, _ := tpmkey.CreateAK(open)
	if _, err := tpmkey.Certify(open, leafPEM, []byte("0000"), akPEM, make([]byte, 32)); err == nil {
		t.Fatal("certify with the wrong PIN succeeded")
	}
	if _, err := tpmkey.Certify(open, leafPEM, []byte("1234"), akPEM, make([]byte, 65)); err == nil {
		t.Fatal("65-byte qualifying data accepted")
	}
}
