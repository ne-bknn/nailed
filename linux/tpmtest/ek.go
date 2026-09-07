package tpmtest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/ne-bknn/nailed/linux/internal/tpmkey"
)

// The simulator ships without an EK certificate. These helpers play the TPM
// vendor: derive the EK from the TCG default template, certify it under a
// throwaway root and provision the certificate into the EK NV index, so
// tpmkey.EKCertificate and the registration flow can run against it.

// EK certificate NV indices (TCG EK Credential Profile §2.2.1.4).
const (
	nvEKCertRSA = tpm2.TPMHandle(0x01C00002)
	nvEKCertECC = tpm2.TPMHandle(0x01C0000A)
)

// nvWriteChunk keeps every NV write under any TPM's NV buffer maximum.
const nvWriteChunk = 256

// certLifetime is the validity of the throwaway vendor certificates.
const certLifetime = 10 * 365 * 24 * time.Hour

// ekCertSerial is the serial of the throwaway EK certificate.
const ekCertSerial = 0x1234

// paddingDivisor sizes the NV index padding relative to the certificate.
const paddingDivisor = 4

// EKPublic derives the simulator's EK of the given kind.
func EKPublic(tb testing.TB, open tpmkey.Opener, kind tpmkey.EKKind) crypto.PublicKey {
	tb.Helper()
	tpm, err := open()
	if err != nil {
		tb.Fatal(err)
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
		tb.Fatalf("create ek: %v", err)
	}
	defer func() { _, _ = tpm2.FlushContext{FlushHandle: rsp.ObjectHandle}.Execute(tpm) }()
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		tb.Fatal(err)
	}
	key, err := tpm2.Pub(*pub)
	if err != nil {
		tb.Fatal(err)
	}
	return key
}

// IssueEKCertificate mints an EK certificate for ekPub under a throwaway
// vendor root and returns the leaf DER and the root DER.
func IssueEKCertificate(tb testing.TB, ekPub crypto.PublicKey) ([]byte, []byte) {
	tb.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test TPM Vendor Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		tb.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		tb.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(ekCertSerial),
		Subject:      pkix.Name{CommonName: "Test TPM EK"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(certLifetime),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, rootCert, ekPub, rootKey)
	if err != nil {
		tb.Fatalf("issue ek cert: %v", err)
	}
	return der, rootDER
}

// WriteEKCertificate defines the EK certificate index for kind (owner
// hierarchy, owner/auth readable) and writes der followed by padding zero
// bytes, as vendors commonly size the index larger than the certificate.
func WriteEKCertificate(tb testing.TB, open tpmkey.Opener, kind tpmkey.EKKind, der []byte, padding int) {
	tb.Helper()
	tpm, err := open()
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = tpm.Close() }()

	index := nvEKCertRSA
	if kind == tpmkey.EKECC {
		index = nvEKCertECC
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
		tb.Fatalf("nv define: %v", err)
	}
	pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tpm)
	if err != nil {
		tb.Fatal(err)
	}
	for off := 0; off < len(data); off += nvWriteChunk {
		end := min(off+nvWriteChunk, len(data))
		if _, err = (tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: pub.NVName},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data[off:end]},
			Offset:     uint16(off),
		}).Execute(tpm); err != nil {
			tb.Fatalf("nv write at %d: %v", off, err)
		}
	}
}

// ProvisionEKCertificate does what a vendor does at manufacture: derives the
// EK, certifies it and stores the certificate in NV. Returns the EK public
// key, the certificate DER and the vendor root DER (for an RA trust store).
func ProvisionEKCertificate(
	tb testing.TB, open tpmkey.Opener, kind tpmkey.EKKind,
) (crypto.PublicKey, []byte, []byte) {
	tb.Helper()
	pub := EKPublic(tb, open, kind)
	der, root := IssueEKCertificate(tb, pub)
	WriteEKCertificate(tb, open, kind, der, len(der)/paddingDivisor)
	return pub, der, root
}
