package pcpclaim

import (
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
)

// TPM 2.0 constants (TPM Library Part 2: Structures).
const (
	// TPMGeneratedValue is TPM_GENERATED_VALUE, the first field of every
	// TPMS_ATTEST.
	TPMGeneratedValue uint32 = 0xFF544347
	// TPMSTAttestCertify is TPM_ST_ATTEST_CERTIFY (TPM2_Certify output).
	TPMSTAttestCertify uint16 = 0x8017
	// TPMSTAttestQuote is TPM_ST_ATTEST_QUOTE (TPM2_Quote output).
	TPMSTAttestQuote uint16 = 0x8018

	// AlgRSASSA is TPM_ALG_RSASSA (PKCS#1 v1.5).
	AlgRSASSA uint16 = 0x0014
	// AlgRSAPSS is TPM_ALG_RSAPSS.
	AlgRSAPSS uint16 = 0x0016
	// AlgECDSA is TPM_ALG_ECDSA.
	AlgECDSA uint16 = 0x0018

	sizePrefixLen   = 2
	attestMagicLen  = 4
	attestTypeLen   = 2
	algIDLen        = 2
	maxTPM2BPayload = math.MaxUint16
)

// StripSizePrefix returns the inner bytes when b is a TPM2B (a big-endian
// 16-bit size followed by exactly that many bytes) and true; otherwise b
// unchanged and false. Both the certifyInfo and the public area may or may
// not carry the prefix in the PCP blob — the docs §1.1 fields never do.
func StripSizePrefix(b []byte) ([]byte, bool) {
	if len(b) < sizePrefixLen {
		return b, false
	}
	if int(binary.BigEndian.Uint16(b)) != len(b)-sizePrefixLen {
		return b, false
	}
	return b[sizePrefixLen:], true
}

// AttestType returns the TPMS_ATTEST type of b (after an optional size
// prefix) and true when b starts with TPM_GENERATED_VALUE; otherwise 0 and
// false. It lets the debug command tell a certify from a quote.
func AttestType(b []byte) (uint16, bool) {
	inner, _ := StripSizePrefix(b)
	if len(inner) < attestMagicLen+attestTypeLen {
		return 0, false
	}
	if binary.BigEndian.Uint32(inner) != TPMGeneratedValue {
		return 0, false
	}
	return binary.BigEndian.Uint16(inner[attestMagicLen:]), true
}

// Signature is a decoded TPMT_SIGNATURE: the sigAlg selector, the hash
// algorithm, and either the ECDSA r/s parameters or the RSA signature.
type Signature struct {
	Alg  uint16
	Hash uint16
	// R and S are the TPM2B_ECC_PARAMETER payloads (ECDSA only).
	R, S []byte
	// Sig is the TPM2B_PUBLIC_KEY_RSA payload (RSASSA / RSAPSS only).
	Sig []byte
}

// ParseSignature decodes a TPMT_SIGNATURE. The whole input must be consumed.
func ParseSignature(b []byte) (Signature, error) {
	if len(b) < algIDLen*2 {
		return Signature{}, fmt.Errorf("%w: TPMT_SIGNATURE too short", ErrMalformed)
	}
	s := Signature{
		Alg:  binary.BigEndian.Uint16(b),
		Hash: binary.BigEndian.Uint16(b[algIDLen:]),
	}
	rest := b[algIDLen*2:]
	var err error
	switch s.Alg {
	case AlgECDSA:
		if s.R, rest, err = readTPM2B(rest); err != nil {
			return Signature{}, fmt.Errorf("%w: ECDSA r: %w", ErrMalformed, err)
		}
		if s.S, rest, err = readTPM2B(rest); err != nil {
			return Signature{}, fmt.Errorf("%w: ECDSA s: %w", ErrMalformed, err)
		}
	case AlgRSASSA, AlgRSAPSS:
		if s.Sig, rest, err = readTPM2B(rest); err != nil {
			return Signature{}, fmt.Errorf("%w: RSA sig: %w", ErrMalformed, err)
		}
	default:
		return Signature{}, fmt.Errorf("%w: unsupported sigAlg %#x", ErrMalformed, s.Alg)
	}
	if len(rest) != 0 {
		return Signature{}, fmt.Errorf("%w: %d trailing bytes after TPMT_SIGNATURE", ErrMalformed, len(rest))
	}
	return s, nil
}

// Encode renders the TPMT_SIGNATURE. Payloads longer than a TPM2B allows
// are truncated to keep Encode total; ParseSignature never yields such.
func (s Signature) Encode() []byte {
	out := binary.BigEndian.AppendUint16(nil, s.Alg)
	out = binary.BigEndian.AppendUint16(out, s.Hash)
	switch s.Alg {
	case AlgECDSA:
		out = appendTPM2B(out, s.R)
		out = appendTPM2B(out, s.S)
	default:
		out = appendTPM2B(out, s.Sig)
	}
	return out
}

// DER returns the signature in the encoding docs/ATTESTATION.md §1.1
// prescribes for the statement's sig field: ASN.1 DER ECDSA-Sig-Value for
// ECDSA (ES256), the raw PKCS#1 v1.5 signature for RSASSA (RS256). RSAPSS
// has no COSE mapping in the contract and is rejected.
func (s Signature) DER() ([]byte, error) {
	switch s.Alg {
	case AlgECDSA:
		der, err := asn1.Marshal(struct{ R, S *big.Int }{
			R: new(big.Int).SetBytes(s.R),
			S: new(big.Int).SetBytes(s.S),
		})
		if err != nil {
			return nil, fmt.Errorf("encode ECDSA-Sig-Value: %w", err)
		}
		return der, nil
	case AlgRSASSA:
		return append([]byte(nil), s.Sig...), nil
	default:
		return nil, fmt.Errorf("%w: sigAlg %#x has no docs §1.1 encoding", ErrMalformed, s.Alg)
	}
}

// IdentityBinding is the TPM 2.0 content of the AIK's
// NCRYPT_PCP_TPM12_IDBINDING_PROPERTY as go-attestation reads it:
// TPM2B_PUBLIC ‖ TPM2B_CREATION_DATA ‖ TPM2B_ATTEST ‖ TPMT_SIGNATURE, all
// big-endian. Public is the AIK's TPMT_PUBLIC without its size prefix —
// the ak_pub of docs/ATTESTATION.md §3 and the input of attobj.TPMIdentifier.
type IdentityBinding struct {
	Public       []byte
	CreationData []byte
	Attest       []byte
	Signature    []byte
}

// ParseIdentityBinding splits the property value. The TPMT_SIGNATURE has no
// size prefix and takes the remainder.
func ParseIdentityBinding(b []byte) (*IdentityBinding, error) {
	var ib IdentityBinding
	var err error
	rest := b
	if ib.Public, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: TPM2B_PUBLIC: %w", ErrMalformed, err)
	}
	if ib.CreationData, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: TPM2B_CREATION_DATA: %w", ErrMalformed, err)
	}
	if ib.Attest, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: TPM2B_ATTEST: %w", ErrMalformed, err)
	}
	ib.Signature = rest
	return &ib, nil
}

// Encode renders the binding back into the property's wire form.
func (ib *IdentityBinding) Encode() []byte {
	out := appendTPM2B(nil, ib.Public)
	out = appendTPM2B(out, ib.CreationData)
	out = appendTPM2B(out, ib.Attest)
	return append(out, ib.Signature...)
}

// readTPM2B consumes one size-prefixed field and returns it with the rest.
func readTPM2B(b []byte) ([]byte, []byte, error) {
	if len(b) < sizePrefixLen {
		return nil, nil, fmt.Errorf("%d bytes, need a size prefix", len(b))
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b)-sizePrefixLen < n {
		return nil, nil, fmt.Errorf("size %d exceeds %d remaining bytes", n, len(b)-sizePrefixLen)
	}
	return b[sizePrefixLen : sizePrefixLen+n], b[sizePrefixLen+n:], nil
}

func appendTPM2B(out, payload []byte) []byte {
	if len(payload) > maxTPM2BPayload {
		payload = payload[:maxTPM2BPayload]
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	return append(out, payload...)
}
