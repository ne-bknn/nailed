// Package ari implements the RFC 9773 (ACME Renewal Information) certificate
// identifier: base64url(AKI keyIdentifier) "." base64url(serial), where the
// serial is the content octets of its DER INTEGER (RFC 9773 §4.1), both
// without padding. Pure: no I/O, no internal imports, so both the ACME
// controller (parse) and the enrollment path (encode at issuance) share it.
package ari

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ErrMalformed is returned by Parse for anything that is not a well-formed
// certificate identifier.
var ErrMalformed = errors.New("ari: malformed certificate identifier")

// MaxIDLen bounds Parse input. A 20-byte AKI and a 20-byte serial encode to
// under 60 characters; the bound only keeps pathological URLs out and is
// generous because RFC 5280 does not cap key identifier length.
const MaxIDLen = 1024

// encoding is base64url without padding, strict so that every accepted id
// re-encodes to itself (no non-canonical trailing bits).
func encoding() *base64.Encoding {
	return base64.RawURLEncoding.Strict()
}

// Encode builds the identifier for an AKI key identifier and a non-negative
// serial. An empty aki or a nil/negative serial yields an id Parse rejects;
// use FromCertificate for validated input.
func Encode(aki []byte, serial *big.Int) string {
	enc := encoding()
	return enc.EncodeToString(aki) + "." + enc.EncodeToString(SerialBytes(serial))
}

// FromCertificate returns the identifier of an issued certificate. It fails
// when the certificate carries no Authority Key Identifier or its serial is
// not a non-negative integer, since neither can be identified per RFC 9773.
func FromCertificate(cert *x509.Certificate) (string, error) {
	if len(cert.AuthorityKeyId) == 0 {
		return "", fmt.Errorf("%w: certificate has no authority key identifier", ErrMalformed)
	}
	if cert.SerialNumber == nil || cert.SerialNumber.Sign() < 0 {
		return "", fmt.Errorf("%w: certificate serial is not a non-negative integer", ErrMalformed)
	}
	return Encode(cert.AuthorityKeyId, cert.SerialNumber), nil
}

// Parse splits an identifier into the AKI key identifier and the serial.
// It never panics; every malformed input is ErrMalformed.
func Parse(id string) ([]byte, *big.Int, error) {
	if len(id) > MaxIDLen {
		return nil, nil, fmt.Errorf("%w: too long", ErrMalformed)
	}
	akiPart, serialPart, ok := strings.Cut(id, ".")
	if !ok || strings.Contains(serialPart, ".") {
		return nil, nil, fmt.Errorf("%w: want exactly one dot", ErrMalformed)
	}
	if akiPart == "" || serialPart == "" {
		return nil, nil, fmt.Errorf("%w: empty component", ErrMalformed)
	}
	enc := encoding()
	aki, err := enc.DecodeString(akiPart)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: aki: %w", ErrMalformed, err)
	}
	raw, err := enc.DecodeString(serialPart)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: serial: %w", ErrMalformed, err)
	}
	serial, err := parseSerialBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	return aki, serial, nil
}

// SerialBytes is the DER INTEGER content encoding of a non-negative serial
// (X.690 §8.3): big-endian, minimal length, with a leading 0x00 when the top
// bit is set so the value stays positive. A nil or negative serial encodes as
// zero.
func SerialBytes(serial *big.Int) []byte {
	if serial == nil || serial.Sign() <= 0 {
		return []byte{0}
	}
	b := serial.Bytes()
	if b[0]&0x80 != 0 {
		return append([]byte{0}, b...)
	}
	return b
}

// parseSerialBytes inverts SerialBytes, rejecting empty, negative (top bit
// set) and non-minimal encodings so that Encode(Parse(id)) == id.
func parseSerialBytes(b []byte) (*big.Int, error) {
	switch {
	case len(b) == 0:
		return nil, fmt.Errorf("%w: empty serial", ErrMalformed)
	case b[0]&0x80 != 0:
		return nil, fmt.Errorf("%w: negative serial", ErrMalformed)
	case len(b) > 1 && b[0] == 0 && b[1]&0x80 == 0:
		return nil, fmt.Errorf("%w: non-minimal serial encoding", ErrMalformed)
	}
	return new(big.Int).SetBytes(b), nil
}
