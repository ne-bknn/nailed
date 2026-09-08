package pcpclaim

// TPM 2.0 structures inside the claims: TPMS_ATTEST, TPMT_PUBLIC (RSA and
// ECC) and the AIK's RSASSA signatures. Enough of Part 2 to check a claim
// end to end without go-tpm: extraData against the nonce, the certified
// name against the key blob's public area, the signature under the AIK.

// The PCP's AIKs sign with RSASSA over SHA-1 (their TPMT_PUBLIC scheme);
// verifying a claim needs SHA-1 registered, hence the blank import.
import (
	"crypto"
	"crypto/rsa"
	_ "crypto/sha1" //nolint:gosec // G505: verification of the provider's SHA-1 signatures, nothing is signed here
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/binary"
	"fmt"
	"math/big"
)

// More TPM_ALG_ID values (TPM Library Part 2, table 9).
const (
	// AlgRSA is TPM_ALG_RSA (object type).
	AlgRSA uint16 = 0x0001
	// AlgSHA1 is TPM_ALG_SHA1.
	AlgSHA1 uint16 = 0x0004
	// AlgSHA256 is TPM_ALG_SHA256.
	AlgSHA256 uint16 = 0x000B
	// AlgSHA384 is TPM_ALG_SHA384.
	AlgSHA384 uint16 = 0x000C
	// AlgSHA512 is TPM_ALG_SHA512.
	AlgSHA512 uint16 = 0x000D
	// AlgNull is TPM_ALG_NULL.
	AlgNull uint16 = 0x0010
	// AlgECC is TPM_ALG_ECC (object type).
	AlgECC uint16 = 0x0023
	// TPMSTAttestCreation is TPM_ST_ATTEST_CREATION (the identity binding's
	// TPM2B_ATTEST).
	TPMSTAttestCreation uint16 = 0x801A
	// ECCNistP256 is TPM_ECC_NIST_P256.
	ECCNistP256 uint16 = 0x0003
)

// COSE algorithm identifiers for RSASSA-PKCS1-v1_5 (RFC 8812 §2, RFC 8230).
const (
	COSEAlgRS1   = -65535
	COSEAlgRS256 = -257
	COSEAlgRS384 = -258
	COSEAlgRS512 = -259
)

const (
	attestClockInfoLen       = 8 + 4 + 4 + 1 // clock, resetCount, restartCount, safe
	attestFirmwareVersionLen = 8
	publicAttributesLen      = 4
	publicParmsOffset        = algIDLen*2 + publicAttributesLen // type, nameAlg, objectAttributes
	rsaExponentLen           = 4
	pcrSelectCountLen        = 4
	pcrSelectSizeLen         = 1
	bitsPerByte              = 8
	defaultRSAExponent       = 65537
)

// HashFor maps a TPM hash algorithm to the standard library's.
func HashFor(alg uint16) (crypto.Hash, error) {
	switch alg {
	case AlgSHA1:
		return crypto.SHA1, nil
	case AlgSHA256:
		return crypto.SHA256, nil
	case AlgSHA384:
		return crypto.SHA384, nil
	case AlgSHA512:
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("%w: unsupported hash algorithm %#x", ErrMalformed, alg)
	}
}

// COSEAlgRSASSA returns the COSE alg of RSASSA-PKCS1-v1_5 with the given
// TPM hash: RS1 for the SHA-1 scheme the PCP gives its AIKs, RS256 and up
// otherwise. The docs §1.1 statement's alg field.
func COSEAlgRSASSA(hashAlg uint16) (int, error) {
	switch hashAlg {
	case AlgSHA1:
		return COSEAlgRS1, nil
	case AlgSHA256:
		return COSEAlgRS256, nil
	case AlgSHA384:
		return COSEAlgRS384, nil
	case AlgSHA512:
		return COSEAlgRS512, nil
	default:
		return 0, fmt.Errorf("%w: no COSE algorithm for RSASSA with hash %#x", ErrMalformed, hashAlg)
	}
}

// Attest is a decoded TPMS_ATTEST header; Attested is the type-specific
// remainder (TPMS_CERTIFY_INFO, TPMS_QUOTE_INFO, …).
type Attest struct {
	Type            uint16
	QualifiedSigner []byte
	ExtraData       []byte
	ClockInfo       []byte
	FirmwareVersion uint64
	Attested        []byte
}

// ParseAttest decodes a TPMS_ATTEST, with or without a TPM2B size prefix.
func ParseAttest(b []byte) (*Attest, error) {
	inner, _ := StripSizePrefix(b)
	if len(inner) < attestMagicLen+attestTypeLen {
		return nil, fmt.Errorf("%w: TPMS_ATTEST too short", ErrMalformed)
	}
	if binary.BigEndian.Uint32(inner) != TPMGeneratedValue {
		return nil, fmt.Errorf("%w: TPMS_ATTEST magic %#x", ErrMalformed, binary.BigEndian.Uint32(inner))
	}
	a := &Attest{Type: binary.BigEndian.Uint16(inner[attestMagicLen:])}
	rest := inner[attestMagicLen+attestTypeLen:]
	var err error
	if a.QualifiedSigner, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: qualifiedSigner: %w", ErrMalformed, err)
	}
	if a.ExtraData, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: extraData: %w", ErrMalformed, err)
	}
	if len(rest) < attestClockInfoLen+attestFirmwareVersionLen {
		return nil, fmt.Errorf("%w: TPMS_ATTEST truncated before clockInfo", ErrMalformed)
	}
	a.ClockInfo = rest[:attestClockInfoLen]
	a.FirmwareVersion = binary.BigEndian.Uint64(rest[attestClockInfoLen:])
	a.Attested = rest[attestClockInfoLen+attestFirmwareVersionLen:]
	return a, nil
}

// CertifyInfo is TPMS_CERTIFY_INFO: the certified object's name and
// qualified name (TPM2B_NAME payloads, nameAlg ‖ digest).
type CertifyInfo struct {
	Name          []byte
	QualifiedName []byte
}

// Certify decodes the attested part of a TPM_ST_ATTEST_CERTIFY.
func (a *Attest) Certify() (*CertifyInfo, error) {
	if a.Type != TPMSTAttestCertify {
		return nil, fmt.Errorf("%w: attest type %#x is not a certify", ErrMalformed, a.Type)
	}
	var ci CertifyInfo
	var err error
	rest := a.Attested
	if ci.Name, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: certify name: %w", ErrMalformed, err)
	}
	if ci.QualifiedName, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: certify qualifiedName: %w", ErrMalformed, err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes after TPMS_CERTIFY_INFO", ErrMalformed, len(rest))
	}
	return &ci, nil
}

// PCRSelection is one TPMS_PCR_SELECTION: a bank and its bitmap.
type PCRSelection struct {
	Hash   uint16
	Select []byte
}

// Selected lists the PCR indices set in the bitmap (bit i of byte i/8).
func (s PCRSelection) Selected() []int {
	var pcrs []int
	for i, b := range s.Select {
		for bit := range bitsPerByte {
			if b&(1<<bit) != 0 {
				pcrs = append(pcrs, i*bitsPerByte+bit)
			}
		}
	}
	return pcrs
}

// QuoteInfo is TPMS_QUOTE_INFO: the selection quoted and the digest of the
// selected PCR values (in the signing scheme's hash — SHA-1 for the PCP's
// AIKs, whatever the bank).
type QuoteInfo struct {
	PCRSelect []PCRSelection
	PCRDigest []byte
}

// Quote decodes the attested part of a TPM_ST_ATTEST_QUOTE.
func (a *Attest) Quote() (*QuoteInfo, error) {
	if a.Type != TPMSTAttestQuote {
		return nil, fmt.Errorf("%w: attest type %#x is not a quote", ErrMalformed, a.Type)
	}
	rest := a.Attested
	if len(rest) < pcrSelectCountLen {
		return nil, fmt.Errorf("%w: TPML_PCR_SELECTION truncated", ErrMalformed)
	}
	count := binary.BigEndian.Uint32(rest)
	rest = rest[pcrSelectCountLen:]
	var q QuoteInfo
	for range count {
		if len(rest) < algIDLen+pcrSelectSizeLen {
			return nil, fmt.Errorf("%w: TPMS_PCR_SELECTION truncated", ErrMalformed)
		}
		sel := PCRSelection{Hash: binary.BigEndian.Uint16(rest)}
		n := int(rest[algIDLen])
		rest = rest[algIDLen+pcrSelectSizeLen:]
		if len(rest) < n {
			return nil, fmt.Errorf("%w: pcrSelect bitmap truncated", ErrMalformed)
		}
		sel.Select, rest = rest[:n], rest[n:]
		q.PCRSelect = append(q.PCRSelect, sel)
	}
	var err error
	if q.PCRDigest, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: pcrDigest: %w", ErrMalformed, err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes after TPMS_QUOTE_INFO", ErrMalformed, len(rest))
	}
	return &q, nil
}

// ObjectName computes a TPMT_PUBLIC's name: nameAlg ‖ H_nameAlg(public).
func ObjectName(public []byte) ([]byte, error) {
	if len(public) < publicParmsOffset {
		return nil, fmt.Errorf("%w: TPMT_PUBLIC too short", ErrMalformed)
	}
	nameAlg := binary.BigEndian.Uint16(public[algIDLen:])
	h, err := HashFor(nameAlg)
	if err != nil {
		return nil, err
	}
	sum := h.New()
	_, _ = sum.Write(public)
	return sum.Sum(binary.BigEndian.AppendUint16(nil, nameAlg)), nil
}

// RSAPublic is the usable content of an RSA TPMT_PUBLIC: the key and its
// signing scheme (the AIK: RSASSA with SHA-1).
type RSAPublic struct {
	Key        *rsa.PublicKey
	NameAlg    uint16
	Scheme     uint16
	SchemeHash uint16
}

// ECCPublic is the usable content of an ECC TPMT_PUBLIC: the curve and
// point (the identity key: P-256, scheme NULL).
type ECCPublic struct {
	Curve      uint16
	X, Y       []byte
	NameAlg    uint16
	Scheme     uint16
	SchemeHash uint16
}

// ParseRSAPublic decodes an RSA TPMT_PUBLIC (no size prefix).
func ParseRSAPublic(public []byte) (*RSAPublic, error) {
	nameAlg, rest, err := publicParms(public, AlgRSA)
	if err != nil {
		return nil, err
	}
	scheme, schemeHash, rest, err := readScheme(rest)
	if err != nil {
		return nil, err
	}
	if len(rest) < algIDLen+rsaExponentLen {
		return nil, fmt.Errorf("%w: TPMS_RSA_PARMS truncated", ErrMalformed)
	}
	exponent := binary.BigEndian.Uint32(rest[algIDLen:]) // keyBits precedes it
	rest = rest[algIDLen+rsaExponentLen:]
	modulus, rest, err := readTPM2B(rest)
	if err != nil {
		return nil, fmt.Errorf("%w: RSA unique: %w", ErrMalformed, err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes after TPMT_PUBLIC", ErrMalformed, len(rest))
	}
	if exponent == 0 {
		exponent = defaultRSAExponent
	}
	return &RSAPublic{
		Key:        &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(exponent)},
		NameAlg:    nameAlg,
		Scheme:     scheme,
		SchemeHash: schemeHash,
	}, nil
}

// ParseECCPublic decodes an ECC TPMT_PUBLIC (no size prefix).
func ParseECCPublic(public []byte) (*ECCPublic, error) {
	nameAlg, rest, err := publicParms(public, AlgECC)
	if err != nil {
		return nil, err
	}
	scheme, schemeHash, rest, err := readScheme(rest)
	if err != nil {
		return nil, err
	}
	if len(rest) < algIDLen {
		return nil, fmt.Errorf("%w: TPMS_ECC_PARMS truncated", ErrMalformed)
	}
	curve := binary.BigEndian.Uint16(rest)
	if _, _, rest, err = readScheme(rest[algIDLen:]); err != nil { // kdf
		return nil, err
	}
	p := &ECCPublic{Curve: curve, NameAlg: nameAlg, Scheme: scheme, SchemeHash: schemeHash}
	if p.X, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: ECC x: %w", ErrMalformed, err)
	}
	if p.Y, rest, err = readTPM2B(rest); err != nil {
		return nil, fmt.Errorf("%w: ECC y: %w", ErrMalformed, err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes after TPMT_PUBLIC", ErrMalformed, len(rest))
	}
	return p, nil
}

// publicParms checks the object type, skips objectAttributes and authPolicy
// and the symmetric definition, and returns nameAlg with the bytes from the
// asymmetric scheme onwards.
func publicParms(public []byte, wantType uint16) (uint16, []byte, error) {
	if len(public) < publicParmsOffset {
		return 0, nil, fmt.Errorf("%w: TPMT_PUBLIC too short", ErrMalformed)
	}
	if typ := binary.BigEndian.Uint16(public); typ != wantType {
		return 0, nil, fmt.Errorf("%w: TPMT_PUBLIC type %#x, want %#x", ErrMalformed, typ, wantType)
	}
	nameAlg := binary.BigEndian.Uint16(public[algIDLen:])
	_, rest, err := readTPM2B(public[publicParmsOffset:]) // authPolicy
	if err != nil {
		return 0, nil, fmt.Errorf("%w: authPolicy: %w", ErrMalformed, err)
	}
	if len(rest) < algIDLen {
		return 0, nil, fmt.Errorf("%w: TPMT_SYM_DEF_OBJECT truncated", ErrMalformed)
	}
	if binary.BigEndian.Uint16(rest) != AlgNull { // keyBits and mode follow a real symmetric alg
		rest = rest[algIDLen:]
		if len(rest) < algIDLen*2 {
			return 0, nil, fmt.Errorf("%w: TPMT_SYM_DEF_OBJECT truncated", ErrMalformed)
		}
		rest = rest[algIDLen*2:]
	} else {
		rest = rest[algIDLen:]
	}
	return nameAlg, rest, nil
}

// readScheme consumes a TPMT_*_SCHEME: the selector and, unless it is NULL,
// its hash algorithm.
func readScheme(b []byte) (uint16, uint16, []byte, error) {
	if len(b) < algIDLen {
		return 0, 0, nil, fmt.Errorf("%w: scheme truncated", ErrMalformed)
	}
	scheme := binary.BigEndian.Uint16(b)
	if scheme == AlgNull {
		return scheme, 0, b[algIDLen:], nil
	}
	if len(b) < algIDLen*2 {
		return 0, 0, nil, fmt.Errorf("%w: scheme hash truncated", ErrMalformed)
	}
	return scheme, binary.BigEndian.Uint16(b[algIDLen:]), b[algIDLen*2:], nil
}

// ParseKeySignature decodes the signature section of a key attestation. The
// provider writes it bare — the PKCS#1 v1.5 signature without a
// TPMT_SIGNATURE — so a section of the AIK's modulus length is taken as
// RSASSA under the AIK's scheme hash; anything else must be a TPMT_SIGNATURE.
func ParseKeySignature(section []byte, aik *RSAPublic) (Signature, error) {
	if aik != nil && len(section) == aik.Key.Size() {
		return Signature{Alg: AlgRSASSA, Hash: aik.SchemeHash, Sig: section}, nil
	}
	return ParseSignature(section)
}

// VerifyRSASSA checks a PKCS#1 v1.5 signature over message by key, hashing
// with the TPM algorithm hashAlg.
func VerifyRSASSA(key *rsa.PublicKey, hashAlg uint16, message, sig []byte) error {
	h, err := HashFor(hashAlg)
	if err != nil {
		return err
	}
	sum := h.New()
	_, _ = sum.Write(message)
	if err := rsa.VerifyPKCS1v15(key, h, sum.Sum(nil), sig); err != nil {
		return fmt.Errorf("RSASSA-%s signature: %w", h, err)
	}
	return nil
}
