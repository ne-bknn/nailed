// Package attest holds the pure verification primitives behind
// service.Attestation and service.TPMRegistration (PLAN.md §4): TPM 2.0
// structure parsing and signature checks over go-tpm's direct API, EK/AK
// certificate chain rules, App Attest certificate and assertion checks, and
// privacy-CA credential generation. Nothing here touches a port; every
// function is a computation over bytes and keys, which is what the property
// tests and fuzz targets exercise.
package attest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"

	"github.com/ne-bknn/nailed/enroll/attobj"
)

// minRSABits is the smallest AK modulus accepted for RS256.
const minRSABits = 2048

// tpmsAttestTypeOffset is where TPMS_ATTEST.type sits: after the 4-byte
// magic.
const tpmsAttestTypeOffset = 4

// ParsePublic decodes a TPMT_PUBLIC (no size prefix) and requires the
// encoding to be canonical: re-marshaling the parsed structure must
// reproduce the input byte for byte, so trailing or slack bytes are
// rejected rather than silently ignored.
func ParsePublic(raw []byte) (*tpm2.TPMTPublic, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](raw)
	if err != nil {
		return nil, fmt.Errorf("pubArea: %w", err)
	}
	again, err := marshal(pub)
	if err != nil {
		return nil, fmt.Errorf("pubArea: %w", err)
	}
	if !bytes.Equal(again, raw) {
		return nil, errors.New("pubArea: non-canonical encoding")
	}
	return pub, nil
}

// Name computes the TPM Name of an object from its raw TPMT_PUBLIC bytes
// (TPM 2.0 Part 1 §16): nameAlg ‖ H_nameAlg(pubArea). Hashing the wire bytes
// rather than a re-encoding means any modification of pubArea changes the
// name.
func Name(pubArea []byte, nameAlg tpm2.TPMIAlgHash) ([]byte, error) {
	h, err := nameAlg.Hash()
	if err != nil {
		return nil, fmt.Errorf("nameAlg: %w", err)
	}
	if !h.Available() {
		return nil, fmt.Errorf("nameAlg %v not available", nameAlg)
	}
	hasher := h.New()
	hasher.Write(pubArea)
	out := binary.BigEndian.AppendUint16(nil, uint16(nameAlg))
	return hasher.Sum(out), nil
}

// PublicKey converts the key in a TPMT_PUBLIC into a crypto.PublicKey. Only
// RSA and ECC keys are meaningful for signatures.
func PublicKey(pub *tpm2.TPMTPublic) (crypto.PublicKey, error) {
	key, err := tpm2.Pub(*pub)
	if err != nil {
		return nil, fmt.Errorf("pubArea key: %w", err)
	}
	return key, nil
}

// SPKI returns the SubjectPublicKeyInfo DER of the key in a TPMT_PUBLIC —
// the form recorded as the attested key and compared with the CSR
// (docs/ATTESTATION.md §1.1).
func SPKI(pub *tpm2.TPMTPublic) ([]byte, error) {
	key, err := PublicKey(pub)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("pubArea key: %w", err)
	}
	return der, nil
}

// CheckLeafAttributes enforces the attested (leaf) key's object attributes
// (docs/ATTESTATION.md §1.1, WebAuthn §8.3): the key was generated inside
// this TPM and cannot leave it (fixedTPM, fixedParent, sensitiveDataOrigin)
// and it is a signing key. `restricted` must be clear — a restricted key
// only signs TPM-generated structures and could not sign a CSR. `decrypt`
// is allowed: the Linux agent's keys carry sign|decrypt with a NULL scheme.
func CheckLeafAttributes(a tpm2.TPMAObject) error {
	switch {
	case !a.FixedTPM:
		return errors.New("pubArea: fixedTPM not set")
	case !a.FixedParent:
		return errors.New("pubArea: fixedParent not set")
	case !a.SensitiveDataOrigin:
		return errors.New("pubArea: sensitiveDataOrigin not set")
	case !a.SignEncrypt:
		return errors.New("pubArea: sign not set")
	case a.Restricted:
		return errors.New("pubArea: restricted key cannot be a leaf")
	}
	return nil
}

// CheckAKAttributes enforces the attestation key's object attributes
// (docs/ATTESTATION.md §3): a restricted signing key bound to this TPM,
// which is what makes TPM2_Certify statements from it trustworthy.
func CheckAKAttributes(a tpm2.TPMAObject) error {
	switch {
	case !a.FixedTPM:
		return errors.New("ak: fixedTPM not set")
	case !a.FixedParent:
		return errors.New("ak: fixedParent not set")
	case !a.SensitiveDataOrigin:
		return errors.New("ak: sensitiveDataOrigin not set")
	case !a.Restricted:
		return errors.New("ak: restricted not set")
	case !a.SignEncrypt:
		return errors.New("ak: sign not set")
	case a.Decrypt:
		return errors.New("ak: decrypt must not be set")
	}
	return nil
}

// CertifyInfo is what a verifier needs from a TPM2_Certify TPMS_ATTEST.
type CertifyInfo struct {
	// ExtraData is the qualifyingData the caller supplied: SHA-256 of the
	// key authorization (docs/ATTESTATION.md §1).
	ExtraData []byte
	// AttestedName is the Name of the certified object; must equal
	// Name(pubArea).
	AttestedName []byte
}

// ParseCertify decodes a TPMS_ATTEST (no size prefix) produced by
// TPM2_Certify: magic TPM_GENERATED_VALUE, type TPM_ST_ATTEST_CERTIFY, and a
// canonical encoding. Both fixed fields are checked on the raw bytes before
// the reflection-based decoder runs, so a foreign attestation type (whose
// union may carry attacker-sized lists) never reaches its decoder.
func ParseCertify(raw []byte) (*CertifyInfo, error) {
	const headerLen = tpmsAttestTypeOffset + 2
	if len(raw) < headerLen {
		return nil, errors.New("certInfo: truncated header")
	}
	if tpm2.TPMGenerated(binary.BigEndian.Uint32(raw)) != tpm2.TPMGeneratedValue {
		return nil, errors.New("certInfo: magic is not TPM_GENERATED_VALUE")
	}
	if tpm2.TPMST(binary.BigEndian.Uint16(raw[tpmsAttestTypeOffset:])) != tpm2.TPMSTAttestCertify {
		return nil, errors.New("certInfo: type is not TPM_ST_ATTEST_CERTIFY")
	}
	att, err := tpm2.Unmarshal[tpm2.TPMSAttest](raw)
	if err != nil {
		return nil, fmt.Errorf("certInfo: %w", err)
	}
	again, err := marshal(att)
	if err != nil {
		return nil, fmt.Errorf("certInfo: %w", err)
	}
	if !bytes.Equal(again, raw) {
		return nil, errors.New("certInfo: non-canonical encoding")
	}
	info, err := att.Attested.Certify()
	if err != nil {
		return nil, fmt.Errorf("certInfo: %w", err)
	}
	return &CertifyInfo{ExtraData: att.ExtraData.Buffer, AttestedName: info.Name.Buffer}, nil
}

// VerifyCertifySignature checks sig over certInfo under the AK for the
// WebAuthn alg: ES256 is ECDSA P-256 with SHA-256 and an ASN.1 DER
// ECDSA-Sig-Value; RS256 is RSASSA-PKCS1-v1_5 with SHA-256
// (docs/ATTESTATION.md §1.1).
func VerifyCertifySignature(alg int64, ak crypto.PublicKey, certInfo, sig []byte) error {
	digest := sha256.Sum256(certInfo)
	switch alg {
	case attobj.AlgES256:
		key, ok := ak.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("alg ES256 with a %T ak", ak)
		}
		if key.Curve != elliptic.P256() {
			return errors.New("alg ES256 with a non-P-256 ak")
		}
		if !ecdsa.VerifyASN1(key, digest[:], sig) {
			return errors.New("sig does not verify over certInfo")
		}
	case attobj.AlgRS256:
		key, ok := ak.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("alg RS256 with a %T ak", ak)
		}
		if key.N.BitLen() < minRSABits {
			return fmt.Errorf("ak modulus %d bits, want >= %d", key.N.BitLen(), minRSABits)
		}
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("sig does not verify over certInfo")
		}
	default:
		return fmt.Errorf("unsupported alg %d", alg)
	}
	return nil
}

// marshal is tpm2.Marshal with its panic turned into an error: the decoder
// accepts inputs the encoder then refuses (e.g. union selectors it cannot
// re-encode), and a verifier must never panic on untrusted bytes.
func marshal(v tpm2.Marshallable) ([]byte, error) {
	var out []byte
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("re-encode: %v", r)
			}
		}()
		out = tpm2.Marshal(v)
	}()
	return out, err
}
