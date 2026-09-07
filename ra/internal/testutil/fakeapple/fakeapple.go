// Package fakeapple synthesizes what DCAppAttestService produces — an App
// Attest root → intermediate → credCert chain, the attestation object with
// Apple's nonce extension, and the key-binding assertion nailed adds
// (docs/ATTESTATION.md §1.2) — so the RA's apple-appattest verifier can be
// exercised without a Mac. Every knob a negative test needs is a field of
// Request; zero values are the honest ones. Test-only.
package fakeapple

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	"github.com/ne-bknn/nailed/enroll/attobj"
)

// CA is a synthetic App Attest hierarchy.
type CA struct {
	Root         *x509.Certificate
	Intermediate *x509.Certificate
	rootKey      *ecdsa.PrivateKey
	intKey       *ecdsa.PrivateKey
}

// oidAppleNonce is the credCert nonce extension (1.2.840.113635.100.8.2).
func oidAppleNonce() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
}

// nonceExtension is SEQUENCE { [1] EXPLICIT OCTET STRING }.
type nonceExtension struct {
	Nonce []byte `asn1:"tag:1,explicit"`
}

const certValidity = 24 * time.Hour

// NewCA mints a root and an intermediate, both P-384 like Apple's.
func NewCA() (*CA, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	root, err := selfSigned(rootKey, "Apple App Attestation Root CA")
	if err != nil {
		return nil, err
	}
	intKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	intTmpl := caTemplate("Apple App Attestation CA 1")
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, root, &intKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("fakeapple: intermediate: %w", err)
	}
	inter, err := x509.ParseCertificate(intDER)
	if err != nil {
		return nil, err
	}
	return &CA{Root: root, Intermediate: inter, rootKey: rootKey, intKey: intKey}, nil
}

// RootPEM is the root for RA_ATTEST_APPLE_ROOT. The CN matches the real
// root's, which the trust store checks.
func (ca *CA) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Root.Raw})
}

func caTemplate(cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"nailed test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(certValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
}

func selfSigned(key *ecdsa.PrivateKey, cn string) (*x509.Certificate, error) {
	tmpl := caTemplate(cn)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("fakeapple: root: %w", err)
	}
	return x509.ParseCertificate(der)
}

// Request describes one attestation + key binding to synthesize.
type Request struct {
	// AppKey is the App Attest key (P-256).
	AppKey *ecdsa.PrivateKey
	// AppID is <teamID>.<bundleID>; rpIdHash is its SHA-256.
	AppID string
	// KeyAuthorization is the ACME key authorization (clientData).
	KeyAuthorization string
	// SESPKI is the Secure Enclave signing key's SubjectPublicKeyInfo DER.
	// Nil omits the key binding.
	SESPKI []byte

	// Knobs for negative tests.

	// AAGUID overrides the environment label ("appattest").
	AAGUID string
	// SignCount overrides the attestation authData counter (0).
	SignCount uint32
	// AssertionSignCount overrides the assertion counter (1).
	AssertionSignCount uint32
	// RPIDHash overrides SHA-256(AppID) in both authenticator data.
	RPIDHash []byte
	// AssertionSPKI is the SPKI the assertion actually covers (SESPKI).
	AssertionSPKI []byte
	// Nonce overrides the credCert nonce.
	Nonce []byte
	// CredentialID overrides authData.credentialId.
	CredentialID []byte
	// Signer overrides the intermediate that signs credCert (an attacker's
	// CA).
	Signer *CA
}

// Response is the synthesized challenge material.
type Response struct {
	// AttObj is the CBOR attestation object.
	AttObj []byte
	// Assertion is the CBOR assertion object; nil without SESPKI.
	Assertion []byte
	// AuthData is the raw authenticator data inside AttObj.
	AuthData []byte
	// CredCert is the leaf certificate (DER).
	CredCert []byte
}

// withDefaults fills the honest values for unset knobs.
func (r Request) withDefaults() Request {
	if r.AAGUID == "" {
		r.AAGUID = "appattest"
	}
	if r.AssertionSignCount == 0 {
		r.AssertionSignCount = 1
	}
	if r.RPIDHash == nil {
		sum := sha256.Sum256([]byte(r.AppID))
		r.RPIDHash = sum[:]
	}
	if r.AssertionSPKI == nil {
		r.AssertionSPKI = r.SESPKI
	}
	return r
}

// Attest produces the attestation object and key-binding assertion.
func (ca *CA) Attest(req Request) (*Response, error) {
	req = req.withDefaults()
	authData, err := attestationAuthData(req)
	if err != nil {
		return nil, err
	}
	nonce := req.Nonce
	if nonce == nil {
		nonce = attobj.AppleNonce(authData, attobj.KeyAuthorizationHash(req.KeyAuthorization))
	}
	signer := ca
	if req.Signer != nil {
		signer = req.Signer
	}
	credCert, err := signer.issueCredCert(&req.AppKey.PublicKey, nonce)
	if err != nil {
		return nil, err
	}
	attObj, err := attobj.EncodeAppleAppAttest(&attobj.AppleAppAttestStatement{
		X5c:     [][]byte{credCert, signer.Intermediate.Raw},
		Receipt: []byte("receipt"),
	}, authData)
	if err != nil {
		return nil, err
	}
	resp := &Response{AttObj: attObj, AuthData: authData, CredCert: credCert}
	if req.SESPKI == nil {
		return resp, nil
	}
	if resp.Assertion, err = keyBindingAssertion(req); err != nil {
		return nil, err
	}
	return resp, nil
}

// attestationAuthData is the attestation's authenticator data: rpIdHash,
// AT flag, counter, and the attested credential (AAGUID, key id, COSE key).
func attestationAuthData(req Request) ([]byte, error) {
	keyID, err := attobj.AppleKeyID(&req.AppKey.PublicKey)
	if err != nil {
		return nil, err
	}
	credentialID := req.CredentialID
	if credentialID == nil {
		credentialID = keyID
	}
	coseKey, err := attobj.EncodeCOSEP256(&req.AppKey.PublicKey)
	if err != nil {
		return nil, err
	}
	aaguid := make([]byte, 16)
	copy(aaguid, req.AAGUID)
	return (&attobj.AuthData{
		RPIDHash:            req.RPIDHash,
		Flags:               attobj.FlagAttestedCredentialData,
		SignCount:           req.SignCount,
		AAGUID:              aaguid,
		CredentialID:        credentialID,
		CredentialPublicKey: coseKey,
	}).Encode()
}

// keyBindingAssertion is generateAssertion(keyId, SHA-256(keyAuthorization
// ‖ spki)) as an assertion object.
func keyBindingAssertion(req Request) ([]byte, error) {
	assertionData, err := (&attobj.AuthData{RPIDHash: req.RPIDHash, SignCount: req.AssertionSignCount}).Encode()
	if err != nil {
		return nil, err
	}
	sig, err := Sign(req.AppKey, assertionData, attobj.KeyBindingClientDataHash(req.KeyAuthorization, req.AssertionSPKI))
	if err != nil {
		return nil, err
	}
	return attobj.EncodeAppleAssertion(&attobj.AppleAssertion{Signature: sig, AuthenticatorData: assertionData})
}

// Sign produces an App Attest assertion signature: ECDSA/SHA-256 over
// nonce = SHA-256(authenticatorData ‖ clientDataHash).
func Sign(key *ecdsa.PrivateKey, authenticatorData, clientDataHash []byte) ([]byte, error) {
	nonce := attobj.AppleNonce(authenticatorData, clientDataHash)
	digest := sha256.Sum256(nonce)
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}

// issueCredCert issues the leaf with the nonce extension.
func (ca *CA) issueCredCert(pub *ecdsa.PublicKey, nonce []byte) ([]byte, error) {
	ext, err := asn1.Marshal(nonceExtension{Nonce: nonce})
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "nailed-app-attest-key", Organization: []string{"nailed test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(certValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		ExtraExtensions:       []pkix.Extension{{Id: oidAppleNonce(), Value: ext}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Intermediate, pub, ca.intKey)
	if err != nil {
		return nil, fmt.Errorf("fakeapple: credCert: %w", err)
	}
	return der, nil
}
