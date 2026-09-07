package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
)

// AppleAAGUIDs are the authenticator ids App Attest places in authData:
// "appattest" for the production environment, "appattestdevelop" for the
// development one, each zero-padded to 16 bytes (Apple, "Validating apps
// that connect to your server", step 7).
const (
	AppleAAGUIDProduction  = "appattest"
	AppleAAGUIDDevelopment = "appattestdevelop"
	aaguidLen              = 16
)

// oidAppleNonce is the credCert extension carrying the attestation nonce
// (1.2.840.113635.100.8.2).
func oidAppleNonce() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
}

// appleNonceExtension is the extension value: SEQUENCE { [1] EXPLICIT OCTET
// STRING }.
type appleNonceExtension struct {
	Nonce []byte `asn1:"tag:1,explicit"`
}

// AAGUID returns the 16-byte authenticator id for an environment label.
func AAGUID(label string) []byte {
	out := make([]byte, aaguidLen)
	copy(out, label)
	return out
}

// VerifyAppleChain verifies an apple-appattest x5c (credCert, intermediate)
// to the App Attest root and returns credCert (Apple step 1). The credCert
// key must be ECDSA P-256 — the only key App Attest issues.
func VerifyAppleChain(x5c [][]byte, root *x509.CertPool, now time.Time) (*x509.Certificate, *ecdsa.PublicKey, error) {
	leaf, inters, err := parseChain(x5c)
	if err != nil {
		return nil, nil, fmt.Errorf("x5c: %w", err)
	}
	if leaf.IsCA {
		return nil, nil, errors.New("x5c: credCert is a CA")
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, nil, errors.New("x5c: credCert key is not ECDSA P-256")
	}
	if err := verifyChain(leaf, inters, root, now); err != nil {
		return nil, nil, fmt.Errorf("x5c: %w", err)
	}
	return leaf, key, nil
}

// AppleNonceExtension extracts the attestation nonce from credCert (Apple
// step 3).
func AppleNonceExtension(credCert *x509.Certificate) ([]byte, error) {
	for _, ext := range credCert.Extensions {
		if !ext.Id.Equal(oidAppleNonce()) {
			continue
		}
		var v appleNonceExtension
		rest, err := asn1.Unmarshal(ext.Value, &v)
		if err != nil {
			return nil, fmt.Errorf("credCert nonce extension: %w", err)
		}
		if len(rest) != 0 {
			return nil, errors.New("credCert nonce extension: trailing bytes")
		}
		if len(v.Nonce) != sha256.Size {
			return nil, fmt.Errorf("credCert nonce extension: %d bytes, want %d", len(v.Nonce), sha256.Size)
		}
		return v.Nonce, nil
	}
	return nil, errors.New("credCert has no nonce extension")
}

// VerifyAppleSignature checks an App Attest assertion signature: ECDSA
// (ASN.1 DER) with SHA-256 over nonce, where nonce is already
// SHA-256(authenticatorData ‖ clientDataHash) (Apple, "Verify the
// assertion", steps 2–3).
func VerifyAppleSignature(key *ecdsa.PublicKey, nonce, sig []byte) error {
	digest := sha256.Sum256(nonce)
	if !ecdsa.VerifyASN1(key, digest[:], sig) {
		return errors.New("assertion signature does not verify")
	}
	return nil
}

// CheckAAGUID accepts the production id, plus the development id when
// allowed.
func CheckAAGUID(got []byte, allowDevelopment bool) error {
	if bytes.Equal(got, AAGUID(AppleAAGUIDProduction)) {
		return nil
	}
	if allowDevelopment && bytes.Equal(got, AAGUID(AppleAAGUIDDevelopment)) {
		return nil
	}
	return fmt.Errorf("aaguid %q is not an accepted App Attest environment", bytes.TrimRight(got, "\x00"))
}
