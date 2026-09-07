package tpmsim

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"
)

// VendorCA plays a TPM manufacturer's EK CA (and, for x5c tests, an AK CA):
// it issues certificates in the TCG EK Credential Profile shape — empty
// subject, the TPM identity in a critical subjectAltName holding only a
// directoryName — which is exactly what the RA has to tolerate.
type VendorCA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// TCG OIDs used in the certificates.
func oidSubjectAltName() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 5, 29, 17} }

func oidTPMManufacturer() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 23, 133, 2, 1} }

func oidTPMModel() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 23, 133, 2, 2} }

func oidTPMVersion() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 23, 133, 2, 3} }

func oidTCGKPEKCertificate() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 23, 133, 8, 1} }

func oidTCGKPAIKCertificate() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 23, 133, 8, 3} }

// Certificate validity used for every test certificate.
const certValidity = 24 * time.Hour

// NewVendorCA mints a self-signed P-256 root.
func NewVendorCA(name string) (*VendorCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"nailed test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(certValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: vendor ca: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &VendorCA{Cert: cert, Key: key}, nil
}

// PEM is the root certificate, for RA_ATTEST_TPM_ROOTS / RA_ATTEST_AK_ROOTS.
func (ca *VendorCA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
}

// IssueEKCert issues an EK certificate (DER) for the public key: empty
// subject, critical TCG SAN, tcg-kp-EKCertificate EKU.
func (ca *VendorCA) IssueEKCert(ekPub crypto.PublicKey) ([]byte, error) {
	return ca.issue(ekPub, x509.KeyUsageKeyEncipherment, oidTCGKPEKCertificate())
}

// IssueAKCert issues an AK certificate (DER) in the WebAuthn §8.3.1 profile
// (tcg-kp-AIKCertificate EKU) for the x5c path.
func (ca *VendorCA) IssueAKCert(akPub crypto.PublicKey) ([]byte, error) {
	return ca.issue(akPub, x509.KeyUsageDigitalSignature, oidTCGKPAIKCertificate())
}

func (ca *VendorCA) issue(pub crypto.PublicKey, usage x509.KeyUsage, eku asn1.ObjectIdentifier) ([]byte, error) {
	san, err := tcgSubjectAltName()
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(certValidity),
		KeyUsage:              usage,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{eku},
		BasicConstraintsValid: true,
		ExtraExtensions:       []pkix.Extension{{Id: oidSubjectAltName(), Critical: true, Value: san}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: issue certificate: %w", err)
	}
	return der, nil
}

// tcgSubjectAltName encodes GeneralNames { directoryName: Name { TPM
// manufacturer, model, version } } — the only name type in a TCG EK SAN.
func tcgSubjectAltName() ([]byte, error) {
	name := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
		{Type: oidTPMManufacturer(), Value: "id:4E41494C"},
		{Type: oidTPMModel(), Value: "nailed-sim"},
		{Type: oidTPMVersion(), Value: "id:00010000"},
	}}
	dn, err := asn1.Marshal(name.ToRDNSequence())
	if err != nil {
		return nil, err
	}
	// directoryName is GeneralName CHOICE [4], constructed.
	general := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: dn}
	return asn1.Marshal([]asn1.RawValue{general})
}
