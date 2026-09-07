package cngstore

import (
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the certificate store's identifier (CERT_SHA1_HASH_PROP_ID), not a security primitive
	"encoding/hex"
	"strings"
)

// ThumbprintSize is the length of a certificate thumbprint in bytes.
const ThumbprintSize = sha1.Size

// ThumbprintOf computes the SHA-1 thumbprint of a DER certificate: the value
// Windows keeps as CERT_SHA1_HASH_PROP_ID and certutil prints.
func ThumbprintOf(der []byte) [ThumbprintSize]byte {
	return sha1.Sum(der) //nolint:gosec // G401: store identifier only, see the import
}

// Thumbprint formats the SHA-1 thumbprint of a DER certificate as uppercase
// hex, the form OpenVPN's cryptoapicert "THUMB:<hex>" and certutil use.
func Thumbprint(der []byte) string { return FormatThumbprint(ThumbprintOf(der)) }

// FormatThumbprint renders a thumbprint as uppercase hex without separators.
func FormatThumbprint(sum [ThumbprintSize]byte) string {
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
