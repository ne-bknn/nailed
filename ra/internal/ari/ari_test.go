package ari_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/ra/internal/ari"
)

// serials draws the serial shapes RFC 5280 certificates carry: zero, small
// values, values whose top bit is set (the DER 0x00-prefix case) and full
// 20-byte serials.
func serials() hegel.Generator[*big.Int] {
	fromBytes := func(b []byte) *big.Int { return new(big.Int).SetBytes(b) }
	highBit := hegel.Map(hegel.Binary(1, 20), func(b []byte) *big.Int {
		b[0] |= 0x80
		return fromBytes(b)
	})
	return hegel.OneOf(
		hegel.Just(big.NewInt(0)),
		hegel.Map(hegel.Integers[int64](0, 1<<40), big.NewInt),
		highBit,
		hegel.Map(hegel.Binary(20, 20), fromBytes),
		hegel.Map(hegel.Binary(0, 20), fromBytes),
	)
}

func TestCertIDRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		aki := hegel.Draw(ht, hegel.Binary(1, 64))
		serial := hegel.Draw(ht, serials())

		id := ari.Encode(aki, serial)
		gotAKI, gotSerial, err := ari.Parse(id)
		if err != nil {
			ht.Fatalf("Parse(%q): %v", id, err)
		}
		if !bytes.Equal(gotAKI, aki) {
			ht.Fatalf("aki round trip: got %x want %x", gotAKI, aki)
		}
		if gotSerial.Cmp(serial) != 0 {
			ht.Fatalf("serial round trip: got %s want %s", gotSerial, serial)
		}
		// Canonical: re-encoding a parsed id reproduces it.
		if again := ari.Encode(gotAKI, gotSerial); again != id {
			ht.Fatalf("Encode(Parse(id)) = %q, want %q", again, id)
		}
	})
}

func TestSerialBytesIsMinimalDERContent(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		serial := hegel.Draw(ht, serials())
		b := ari.SerialBytes(serial)
		if len(b) == 0 {
			ht.Fatal("empty encoding")
		}
		if b[0]&0x80 != 0 {
			ht.Fatalf("top bit set: %x would decode as negative", b)
		}
		if len(b) > 1 && b[0] == 0 && b[1]&0x80 == 0 {
			ht.Fatalf("non-minimal: %x", b)
		}
		if new(big.Int).SetBytes(b).Cmp(serial) != 0 {
			ht.Fatalf("value changed: %x != %s", b, serial)
		}
	})
}

func TestParseNeverPanicsAndRejectsWrongDotCount(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		// Arbitrary text, biased toward base64url-ish alphabets and dots.
		s := hegel.Draw(ht, hegel.OneOf(
			hegel.Text().MaxSize(300),
			hegel.Text().Alphabet("ABCabc019-_.=").MaxSize(100),
		))
		_, _, err := ari.Parse(s)
		dots := strings.Count(s, ".")
		if dots != 1 && err == nil {
			ht.Fatalf("Parse(%q) accepted a string with %d dots", s, dots)
		}
		if err != nil && !errors.Is(err, ari.ErrMalformed) {
			ht.Fatalf("Parse(%q) error %v is not ErrMalformed", s, err)
		}
	})
}

func TestParseRejectsNonCanonicalForms(t *testing.T) {
	cases := map[string]string{
		"empty":                 "",
		"no dot":                "AQID",
		"two dots":              "AQID.AQID.AQID",
		"empty aki":             ".AQ",
		"empty serial":          "AQID.",
		"padded base64":         "AQID.AQ==",
		"standard base64 chars": "AQ+D.AQ",
		"non-minimal serial":    ari.Encode([]byte{1}, big.NewInt(1))[:len(ari.Encode([]byte{1}, big.NewInt(1)))-2] + "AAE",
		"negative serial":       "AQID.gA",
		"non-zero trailing bits": func() string {
			// "AR" decodes to 0x01 with a non-zero trailing bit under
			// lenient decoding; strict mode refuses it.
			return "AQID.AR"
		}(),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ari.Parse(in); !errors.Is(err, ari.ErrMalformed) {
				t.Fatalf("Parse(%q) = %v, want ErrMalformed", in, err)
			}
		})
	}
}

func TestFromCertificate(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ari test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{9, 8, 7, 6, 5},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial := new(big.Int).SetBytes(bytes.Repeat([]byte{0xff}, 20))
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	id, err := ari.FromCertificate(leaf)
	if err != nil {
		t.Fatalf("FromCertificate: %v", err)
	}
	// RFC 9773 §4.1 shape: base64url(AKI) "." base64url(serial), the serial
	// carrying the 0x00 prefix its top bit demands.
	want := "CQgHBgU." + base64.RawURLEncoding.EncodeToString(append([]byte{0}, bytes.Repeat([]byte{0xff}, 20)...))
	if id != want {
		t.Fatalf("id = %q, want %q", id, want)
	}
	aki, gotSerial, err := ari.Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aki, caTmpl.SubjectKeyId) || gotSerial.Cmp(serial) != 0 {
		t.Fatalf("Parse = (%x, %s), want (%x, %s)", aki, gotSerial, caTmpl.SubjectKeyId, serial)
	}

	t.Run("no aki", func(t *testing.T) {
		if _, err := ari.FromCertificate(caCert); err == nil && len(caCert.AuthorityKeyId) == 0 {
			t.Fatal("FromCertificate accepted a certificate without AKI")
		}
		if _, err := ari.FromCertificate(&x509.Certificate{SerialNumber: big.NewInt(5)}); !errors.Is(err, ari.ErrMalformed) {
			t.Fatalf("FromCertificate without AKI = %v, want ErrMalformed", err)
		}
	})
}

// FuzzParseCertID: Parse never panics and every accepted id re-encodes to
// itself; every Encode of valid input parses back to the same values.
func FuzzParseCertID(f *testing.F) {
	f.Add([]byte{1, 2, 3}, []byte{0x7f}, "AQID.AA")
	f.Add([]byte{0xde, 0xad}, []byte{0x80, 0x01}, "AQID.AR")
	f.Add([]byte{}, []byte{}, "..")
	f.Fuzz(func(t *testing.T, aki, serialBytes []byte, raw string) {
		gotAKI, gotSerial, err := ari.Parse(raw)
		if err == nil {
			if again := ari.Encode(gotAKI, gotSerial); again != raw {
				t.Fatalf("Encode(Parse(%q)) = %q", raw, again)
			}
		} else if !errors.Is(err, ari.ErrMalformed) {
			t.Fatalf("Parse(%q): %v is not ErrMalformed", raw, err)
		}

		if len(aki) == 0 {
			return
		}
		serial := new(big.Int).SetBytes(serialBytes)
		id := ari.Encode(aki, serial)
		a, s, err := ari.Parse(id)
		if len(id) > ari.MaxIDLen {
			if !errors.Is(err, ari.ErrMalformed) {
				t.Fatalf("Parse of a %d-char id: %v, want ErrMalformed (over MaxIDLen)", len(id), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("Parse(Encode(%x, %s)) = %q: %v", aki, serial, id, err)
		}
		if !bytes.Equal(a, aki) || s.Cmp(serial) != 0 {
			t.Fatalf("round trip: (%x, %s) -> (%x, %s)", aki, serial, a, s)
		}
	})
}
