package attobj

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/binary"
	"errors"
	"fmt"
)

// Authenticator data layout (WebAuthn §6.1).
const (
	rpIDHashLen  = 32
	aaguidLen    = 16
	flagsLen     = 1
	signCountLen = 4
	credIDLenLen = 2
	maxCredIDLen = 0xFFFF
	// FlagAttestedCredentialData (AT) marks the presence of attested
	// credential data.
	FlagAttestedCredentialData byte = 0x40
	// FlagExtensionData (ED) marks trailing extensions.
	FlagExtensionData byte = 0x80
)

// AuthData is parsed WebAuthn authenticator data. Only the fields App Attest
// populates are modeled; CredentialPublicKey is the raw COSE_Key so callers
// choose how to interpret it.
type AuthData struct {
	RPIDHash  []byte
	Flags     byte
	SignCount uint32
	// The following are set only when Flags has FlagAttestedCredentialData.
	AAGUID              []byte
	CredentialID        []byte
	CredentialPublicKey []byte
	// Extensions is the raw trailing CBOR when FlagExtensionData is set.
	Extensions []byte
}

// ParseAuthData decodes authenticator data. It never panics on arbitrary
// input; every structural problem is an ErrMalformed.
func ParseAuthData(raw []byte) (*AuthData, error) {
	const fixedLen = rpIDHashLen + flagsLen + signCountLen
	if len(raw) < fixedLen {
		return nil, fmt.Errorf("%w: authData shorter than %d bytes", ErrMalformed, fixedLen)
	}
	ad := &AuthData{
		RPIDHash:  bytes.Clone(raw[:rpIDHashLen]),
		Flags:     raw[rpIDHashLen],
		SignCount: binary.BigEndian.Uint32(raw[rpIDHashLen+flagsLen:]),
	}
	rest := raw[fixedLen:]

	if ad.Flags&FlagAttestedCredentialData != 0 {
		var err error
		if rest, err = ad.parseCredentialData(rest); err != nil {
			return nil, err
		}
	}
	if ad.Flags&FlagExtensionData != 0 {
		n, err := cborItemLength(rest)
		if err != nil {
			return nil, fmt.Errorf("%w: authData extensions: %w", ErrMalformed, err)
		}
		ad.Extensions = bytes.Clone(rest[:n])
		rest = rest[n:]
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes after authData", ErrMalformed, len(rest))
	}
	return ad, nil
}

func (ad *AuthData) parseCredentialData(rest []byte) ([]byte, error) {
	if len(rest) < aaguidLen+credIDLenLen {
		return nil, fmt.Errorf("%w: authData truncated before credential id", ErrMalformed)
	}
	ad.AAGUID = bytes.Clone(rest[:aaguidLen])
	credLen := int(binary.BigEndian.Uint16(rest[aaguidLen:]))
	rest = rest[aaguidLen+credIDLenLen:]
	if len(rest) < credLen {
		return nil, fmt.Errorf("%w: authData truncated inside credential id", ErrMalformed)
	}
	ad.CredentialID = bytes.Clone(rest[:credLen])
	rest = rest[credLen:]
	n, err := cborItemLength(rest)
	if err != nil {
		return nil, fmt.Errorf("%w: authData credential public key: %w", ErrMalformed, err)
	}
	ad.CredentialPublicKey = bytes.Clone(rest[:n])
	return rest[n:], nil
}

// cborItemLength returns how many bytes the first well-formed CBOR item in
// raw occupies.
func cborItemLength(raw []byte) (int, error) {
	if len(raw) == 0 {
		return 0, errors.New("empty")
	}
	dec := decMode.NewDecoder(bytes.NewReader(raw))
	var skip any
	if err := dec.Decode(&skip); err != nil {
		return 0, err
	}
	return dec.NumBytesRead(), nil
}

// Encode serializes authenticator data. Credential data is emitted when
// Flags has FlagAttestedCredentialData, extensions when FlagExtensionData.
func (ad *AuthData) Encode() ([]byte, error) {
	if len(ad.RPIDHash) != rpIDHashLen {
		return nil, fmt.Errorf("%w: rpIdHash must be %d bytes", ErrMalformed, rpIDHashLen)
	}
	out := make([]byte, 0, rpIDHashLen+flagsLen+signCountLen)
	out = append(out, ad.RPIDHash...)
	out = append(out, ad.Flags)
	out = binary.BigEndian.AppendUint32(out, ad.SignCount)
	if ad.Flags&FlagAttestedCredentialData != 0 {
		if len(ad.AAGUID) != aaguidLen {
			return nil, fmt.Errorf("%w: aaguid must be %d bytes", ErrMalformed, aaguidLen)
		}
		if len(ad.CredentialID) > maxCredIDLen {
			return nil, fmt.Errorf("%w: credential id too long", ErrMalformed)
		}
		if n, err := cborItemLength(ad.CredentialPublicKey); err != nil || n != len(ad.CredentialPublicKey) {
			return nil, fmt.Errorf("%w: credential public key is not one CBOR item", ErrMalformed)
		}
		out = append(out, ad.AAGUID...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(ad.CredentialID)))
		out = append(out, ad.CredentialID...)
		out = append(out, ad.CredentialPublicKey...)
	}
	if ad.Flags&FlagExtensionData != 0 {
		if n, err := cborItemLength(ad.Extensions); err != nil || n != len(ad.Extensions) {
			return nil, fmt.Errorf("%w: extensions are not one CBOR item", ErrMalformed)
		}
		out = append(out, ad.Extensions...)
	}
	return out, nil
}

// COSE_Key labels and values for EC2 P-256 (RFC 9053).
const (
	coseKtyEC2   = 2
	coseCrvP256  = 1
	p256CoordLen = 32
	// SEC 1 tag byte of an uncompressed EC point.
	uncompressedPointTag = 0x04
)

type coseEC2Key struct {
	Kty int64  `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint,omitempty"`
	Crv int64  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

// ParseCOSEP256 decodes a COSE_Key that must be an EC2 P-256 public key —
// the only key type App Attest produces.
func ParseCOSEP256(raw []byte) (*ecdsa.PublicKey, error) {
	var k coseEC2Key
	if err := decMode.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("%w: COSE key: %w", ErrMalformed, err)
	}
	if k.Kty != coseKtyEC2 || k.Crv != coseCrvP256 {
		return nil, fmt.Errorf("%w: COSE key is not EC2/P-256 (kty %d, crv %d)", ErrMalformed, k.Kty, k.Crv)
	}
	if len(k.X) != p256CoordLen || len(k.Y) != p256CoordLen {
		return nil, fmt.Errorf("%w: COSE key coordinates must be %d bytes", ErrMalformed, p256CoordLen)
	}
	point := make([]byte, 0, 1+2*p256CoordLen)
	point = append(point, uncompressedPointTag)
	point = append(point, k.X...)
	point = append(point, k.Y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, fmt.Errorf("%w: COSE key: %w", ErrMalformed, err)
	}
	return pub, nil
}

// EncodeCOSEP256 encodes a P-256 public key as a COSE_Key with alg ES256.
func EncodeCOSEP256(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: key is not P-256", ErrMalformed)
	}
	point, err := pub.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	k := coseEC2Key{
		Kty: coseKtyEC2,
		Alg: AlgES256,
		Crv: coseCrvP256,
		X:   point[1 : 1+p256CoordLen],
		Y:   point[1+p256CoordLen:],
	}
	out, err := encMode.Marshal(k)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return out, nil
}

// AppleKeyID is the App Attest key identifier: SHA-256 of the uncompressed
// P-256 point, which App Attest also places in authData.credentialId.
func AppleKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	point, err := pub.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return sha256Sum(point), nil
}
