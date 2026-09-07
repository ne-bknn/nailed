package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"hegel.dev/go/hegel"
)

// selfSigned mints a self-signed certificate with the given serial and
// authority key identifier (self-signed certificates take AKI from the
// template).
func selfSigned(tb testing.TB, serial *big.Int, aki []byte) []byte {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: "ari"},
		NotBefore:      time.Unix(0, 0),
		NotAfter:       time.Unix(1<<31, 0),
		AuthorityKeyId: aki,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	return der
}

// genSerial draws a positive serial of 1..20 bytes, so both the
// high-bit (0x00-prefixed DER) and the short forms appear.
func genSerial() hegel.Generator[*big.Int] {
	return hegel.Map(hegel.Binary(1, 20), func(b []byte) *big.Int {
		n := new(big.Int).SetBytes(b)
		if n.Sign() == 0 {
			n.SetInt64(1)
		}
		return n
	})
}

func TestARICertIDRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		serial := hegel.Draw(ht, genSerial())
		aki := hegel.Draw(ht, hegel.Binary(1, 32))
		der := selfSigned(ht, serial, aki)
		id, err := ARICertID(der)
		if err != nil {
			ht.Fatalf("ARICertID: %v", err)
		}
		gotAKI, gotSerial, err := parseARICertID(id)
		if err != nil {
			ht.Fatalf("parse %q: %v", id, err)
		}
		if !bytes.Equal(gotAKI, aki) || gotSerial.Cmp(serial) != 0 {
			ht.Fatalf("round trip: aki %x serial %s, want %x %s", gotAKI, gotSerial, aki, serial)
		}
	})
}

func TestARICertIDKnownVector(t *testing.T) {
	// RFC 9773 §4.1 example: AKI 69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:AA,
	// serial 00:87:65:43:21 → "aYhba4dGQEHhs3uEe6CuLN4ByKo.AIdlQyE".
	aki := []byte{0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xAA}
	serial := new(big.Int).SetBytes([]byte{0x87, 0x65, 0x43, 0x21})
	id, err := ARICertID(selfSigned(t, serial, aki))
	if err != nil {
		t.Fatal(err)
	}
	if id != "aYhba4dGQEHhs3uEe6CuLN4ByKo.AIdlQyE" {
		t.Fatalf("id = %q", id)
	}
	if _, err := ARICertID(selfSigned(t, big.NewInt(7), nil)); err == nil {
		t.Fatal("certificate without AKI accepted")
	}
}

func TestRenewalInfoAgainstFake(t *testing.T) {
	ctx := context.Background()
	f := newFakeACME(t)
	if _, err := RenewalInfo(ctx, f.directoryURL(), selfSigned(t, big.NewInt(5), []byte{9})); !errors.Is(err, ErrNoARI) {
		t.Fatalf("without renewalInfo: err = %v, want ErrNoARI", err)
	}

	start := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	var seenID string
	f.ari = func(id string) (*RenewalWindow, bool) {
		seenID = id
		return &RenewalWindow{Start: start, End: start.Add(time.Hour), ExplanationURL: "https://ra.test/why"}, true
	}
	der := selfSigned(t, big.NewInt(0x1234), []byte{0xAB, 0xCD})
	w, err := RenewalInfo(ctx, f.directoryURL(), der)
	if err != nil {
		t.Fatalf("RenewalInfo: %v", err)
	}
	if !w.Start.Equal(start) || !w.End.Equal(start.Add(time.Hour)) || w.ExplanationURL != "https://ra.test/why" {
		t.Fatalf("window = %+v", w)
	}
	wantID, _ := ARICertID(der)
	if seenID != wantID {
		t.Fatalf("server saw id %q, want %q", seenID, wantID)
	}

	f.ari = func(string) (*RenewalWindow, bool) { return nil, false }
	if _, err := RenewalInfo(ctx, f.directoryURL(), der); err == nil {
		t.Fatal("unknown certificate accepted")
	}
}

// genInstant draws a time within a few years of a fixed epoch, at second
// granularity, so durations never overflow.
func genInstant() hegel.Generator[time.Time] {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return hegel.Map(hegel.Integers[int64](-5*365*86400, 5*365*86400), func(s int64) time.Time {
		return base.Add(time.Duration(s) * time.Second)
	})
}

func TestNeedsRenewalProperties(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		notBefore := hegel.Draw(ht, genInstant())
		validity := time.Duration(hegel.Draw(ht, hegel.Integers[int64](0, 400*86400))) * time.Second
		notAfter := notBefore.Add(validity)
		now := hegel.Draw(ht, genInstant())
		later := now.Add(time.Duration(hegel.Draw(ht, hegel.Integers[int64](0, 100*86400))) * time.Second)

		var window *RenewalWindow
		if hegel.Draw(ht, hegel.Booleans()) {
			start := hegel.Draw(ht, genInstant())
			window = &RenewalWindow{Start: start, End: start.Add(time.Duration(hegel.Draw(ht, hegel.Integers[int64](0, 86400))) * time.Second)}
		}

		got := NeedsRenewal(now, notBefore, notAfter, window)
		// Monotone in now: once due, stays due.
		if got && !NeedsRenewal(later, notBefore, notAfter, window) {
			ht.Fatalf("not monotone: due at %v but not at %v", now, later)
		}
		switch {
		case window != nil:
			// Never before the window starts; always once it has started
			// (so a window entirely in the past is due).
			if got != !now.Before(window.Start) {
				ht.Fatalf("window rule: now=%v start=%v got=%v", now, window.Start, got)
			}
			if now.After(window.End) && !got {
				ht.Fatal("window entirely in the past not due")
			}
		case validity == 0:
			if !got {
				ht.Fatal("empty validity not due")
			}
		default:
			// Exactly the last-third rule.
			want := notAfter.Sub(now) < validity/3
			if got != want {
				ht.Fatalf("last-third rule: remaining=%v validity=%v got=%v", notAfter.Sub(now), validity, got)
			}
		}
	})
}

func TestNeedsRenewalExamples(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(90 * 24 * time.Hour)
	if NeedsRenewal(nb.Add(24*time.Hour), nb, na, nil) {
		t.Fatal("fresh certificate due")
	}
	if !NeedsRenewal(na.Add(-24*time.Hour), nb, na, nil) {
		t.Fatal("certificate expiring tomorrow not due")
	}
	if NeedsRenewal(na.Add(-31*24*time.Hour), nb, na, nil) {
		t.Fatal("31 of 90 days left is more than a third")
	}
	if !NeedsRenewal(na.Add(-29*24*time.Hour), nb, na, nil) {
		t.Fatal("29 of 90 days left is less than a third")
	}
	if !NeedsRenewal(nb, na, nb, nil) {
		t.Fatal("inverted validity not due")
	}
}

func FuzzParseRenewalWindow(f *testing.F) {
	f.Add([]byte(`{"suggestedWindow":{"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"}}`))
	f.Add([]byte(`{"suggestedWindow":{"start":"2026-01-02T00:00:00Z","end":"2026-01-01T00:00:00Z"}}`))
	f.Add([]byte(`{"suggestedWindow":{"start":"2026-01-01T00:00:00Z"}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, raw []byte) {
		w, err := parseRenewalWindow(raw)
		if err != nil {
			if w != nil {
				t.Fatal("window returned with error")
			}
			return
		}
		if w.Start.IsZero() || w.End.IsZero() || w.End.Before(w.Start) {
			t.Fatalf("accepted inconsistent window %+v", w)
		}
		// Any accepted window yields a decision that agrees with the
		// window rule for an arbitrary now.
		if !NeedsRenewal(w.Start, w.Start, w.End, w) {
			t.Fatal("not due at window start")
		}
	})
}
