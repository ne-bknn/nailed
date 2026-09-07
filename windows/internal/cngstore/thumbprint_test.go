package cngstore_test

import (
	"crypto/sha1" //nolint:gosec // G505: the reference value of a thumbprint is SHA-1 by definition
	"encoding/hex"
	"strings"
	"testing"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/windows/internal/cngstore"
)

func TestThumbprintFormat(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		der := hegel.Draw(ht, hegel.Binary(0, 2048))
		tp := cngstore.Thumbprint(der)
		if len(tp) != 2*cngstore.ThumbprintSize {
			ht.Fatalf("thumbprint %q has %d chars, want %d", tp, len(tp), 2*cngstore.ThumbprintSize)
		}
		if tp != strings.ToUpper(tp) {
			ht.Fatalf("thumbprint %q is not uppercase", tp)
		}
		want := sha1.Sum(der) //nolint:gosec // G401: reference value
		if tp != strings.ToUpper(hex.EncodeToString(want[:])) {
			ht.Fatalf("thumbprint %q is not the SHA-1 of the input", tp)
		}
		// The hex form decodes back to the raw thumbprint (certutil and
		// OpenVPN accept either case).
		raw, err := hex.DecodeString(strings.ToLower(tp))
		if err != nil || [cngstore.ThumbprintSize]byte(raw) != cngstore.ThumbprintOf(der) {
			ht.Fatalf("thumbprint %q does not decode to ThumbprintOf: %v", tp, err)
		}
		if cngstore.FormatThumbprint(cngstore.ThumbprintOf(der)) != tp {
			ht.Fatal("FormatThumbprint(ThumbprintOf) differs from Thumbprint")
		}
	})
}
