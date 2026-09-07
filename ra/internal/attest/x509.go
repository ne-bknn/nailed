package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Certificate profile OIDs.
func oidSubjectAltName() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 5, 29, 17} }

// oidTCGKPAIKCertificate is tcg-kp-AIKCertificate (TCG EK Credential
// Profile §3.2.9), the EKU WebAuthn §8.3.1 requires on AK certificates.
func oidTCGKPAIKCertificate() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 23, 133, 8, 3} }

// parseCertificate parses DER and drops the subjectAltName from the
// unhandled critical extensions. TCG EK and AK certificates have an empty
// subject and carry the TPM identity in a critical SAN holding only a
// directoryName, which crypto/x509 does not model and would otherwise refuse
// at Verify (the same relaxation go-attestation applies).
func parseCertificate(der []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	cert.UnhandledCriticalExtensions = slices.DeleteFunc(cert.UnhandledCriticalExtensions,
		func(oid asn1.ObjectIdentifier) bool { return oid.Equal(oidSubjectAltName()) })
	return cert, nil
}

// verifyChain verifies leaf → intermediates → roots at now with no EKU
// requirement: attestation certificates carry TCG or Apple EKUs Go does not
// know, and each caller enforces the ones its profile mandates.
func verifyChain(leaf *x509.Certificate, intermediates []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	if roots == nil {
		return errors.New("no trust roots configured")
	}
	inters := x509.NewCertPool()
	for _, c := range intermediates {
		inters.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

// parseChain parses a DER chain, leaf first.
func parseChain(x5c [][]byte) (*x509.Certificate, []*x509.Certificate, error) {
	if len(x5c) == 0 {
		return nil, nil, errors.New("empty certificate chain")
	}
	leaf, err := parseCertificate(x5c[0])
	if err != nil {
		return nil, nil, fmt.Errorf("leaf certificate: %w", err)
	}
	inters := make([]*x509.Certificate, 0, len(x5c)-1)
	for i, der := range x5c[1:] {
		c, err := parseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("chain certificate %d: %w", i+1, err)
		}
		inters = append(inters, c)
	}
	return leaf, inters, nil
}

// VerifyEKCert parses a TPM endorsement key certificate and verifies it to
// the vendor roots (docs/ATTESTATION.md §3). The EK must be an RSA (>= 2048
// bits) or ECC P-256 key: those are the TCG default EK profiles and what
// credential activation can wrap a secret to.
func VerifyEKCert(der []byte, roots *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	cert, err := parseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ek certificate: %w", err)
	}
	if cert.IsCA {
		return nil, errors.New("ek certificate: is a CA")
	}
	if err := checkEKKey(cert.PublicKey); err != nil {
		return nil, fmt.Errorf("ek certificate: %w", err)
	}
	if err := verifyChain(cert, nil, roots, now); err != nil {
		return nil, fmt.Errorf("ek certificate: %w", err)
	}
	return cert, nil
}

func checkEKKey(key any) error {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < minRSABits {
			return fmt.Errorf("rsa key %d bits, want >= %d", k.N.BitLen(), minRSABits)
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return errors.New("ecc key is not P-256")
		}
	default:
		return fmt.Errorf("unsupported key type %T", key)
	}
	return nil
}

// VerifyAKChain verifies a tpm-statement x5c chain (leaf first) to the AK
// roots and returns the AK certificate (docs/ATTESTATION.md §1.1). WebAuthn
// §8.3.1 profile: an end-entity certificate with the tcg-kp-AIKCertificate
// EKU.
func VerifyAKChain(x5c [][]byte, roots *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	leaf, inters, err := parseChain(x5c)
	if err != nil {
		return nil, fmt.Errorf("x5c: %w", err)
	}
	if leaf.IsCA {
		return nil, errors.New("x5c: ak certificate is a CA")
	}
	hasEKU := slices.ContainsFunc(leaf.UnknownExtKeyUsage,
		func(oid asn1.ObjectIdentifier) bool { return oid.Equal(oidTCGKPAIKCertificate()) })
	if !hasEKU {
		return nil, errors.New("x5c: ak certificate lacks the tcg-kp-AIKCertificate EKU")
	}
	if err := verifyChain(leaf, inters, roots, now); err != nil {
		return nil, fmt.Errorf("x5c: %w", err)
	}
	return leaf, nil
}
