// Package rnd generates the random identifiers and secrets the RA hands out.
package rnd

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// Token returns a 128-bit random value, base64url without padding — the
// entropy floor draft-ietf-acme-device-attest §8 requires for challenge
// tokens; used for every public identifier.
func Token() (string, error) {
	b, err := Bytes(16)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Bytes returns n cryptographically random bytes.
func Bytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("rnd: %w", err)
	}
	return b, nil
}
