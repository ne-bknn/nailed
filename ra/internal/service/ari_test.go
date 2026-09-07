package service

import (
	"errors"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// Validity bounds for generated certificates: one second up to ten years.
const (
	maxValiditySeconds = 10 * 365 * 24 * 3600
	maxUnixSeconds     = 4_000_000_000
)

// drawValidity draws a non-empty validity period and an arbitrary "now".
func drawValidity(ht *hegel.T) (time.Time, time.Time, time.Time) {
	nb := time.Unix(hegel.Draw(ht, hegel.Integers[int64](0, maxUnixSeconds)), 0).UTC()
	validity := time.Duration(hegel.Draw(ht, hegel.Integers[int64](1, maxValiditySeconds))) * time.Second
	now := time.Unix(hegel.Draw(ht, hegel.Integers[int64](0, maxUnixSeconds)), 0).UTC()
	return nb, nb.Add(validity), now
}

func TestSuggestedWindowInsideValidity(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		nb, na, now := drawValidity(ht)
		w := SuggestedWindow(nb, na, now, false)
		if w.Start.Before(nb) || !w.Start.Before(w.End) || w.End.After(na) {
			ht.Fatalf("window [%s, %s] not within (%s, %s) or empty", w.Start, w.End, nb, na)
		}
		if w.RetryAfter < retryAfterFloor || w.RetryAfter > retryAfterCeiling {
			ht.Fatalf("RetryAfter %s outside [%s, %s]", w.RetryAfter, retryAfterFloor, retryAfterCeiling)
		}
	})
}

func TestSuggestedWindowLastThird(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		nb, na, now := drawValidity(ht)
		validity := na.Sub(nb)
		w := SuggestedWindow(nb, na, now, false)
		switch {
		case validity >= 12*time.Hour:
			// Floors are inactive: exactly docs §5.
			if !w.Start.Equal(na.Add(-validity/3)) || !w.End.Equal(na.Add(-validity/6)) {
				ht.Fatalf("validity %s: window [%s, %s], want [%s, %s]",
					validity, w.Start, w.End, na.Add(-validity/3), na.Add(-validity/6))
			}
		case validity > time.Hour:
			// Start floor of 4h (clamped to notBefore), end floor of 1h.
			wantStart := na.Add(-4 * time.Hour)
			if wantStart.Before(nb) {
				wantStart = nb
			}
			wantEnd := na.Add(-max(validity/6, time.Hour))
			if !w.Start.Equal(wantStart) || !w.End.Equal(wantEnd) {
				ht.Fatalf("validity %s: window [%s, %s], want [%s, %s]", validity, w.Start, w.End, wantStart, wantEnd)
			}
		default:
			// Too short for the floors: the whole validity.
			if !w.Start.Equal(nb) || !w.End.Equal(na) {
				ht.Fatalf("validity %s: window [%s, %s], want the whole validity", validity, w.Start, w.End)
			}
		}
	})
}

func TestSuggestedWindowStartMonotoneInValidity(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		nb := time.Unix(hegel.Draw(ht, hegel.Integers[int64](0, maxUnixSeconds)), 0).UTC()
		v1 := time.Duration(hegel.Draw(ht, hegel.Integers[int64](1, maxValiditySeconds))) * time.Second
		v2 := time.Duration(hegel.Draw(ht, hegel.Integers[int64](1, maxValiditySeconds))) * time.Second
		if v1 > v2 {
			v1, v2 = v2, v1
		}
		now := nb
		w1 := SuggestedWindow(nb, nb.Add(v1), now, false)
		w2 := SuggestedWindow(nb, nb.Add(v2), now, false)
		if w1.Start.After(w2.Start) {
			ht.Fatalf("validity %s starts at %s, longer %s starts earlier at %s", v1, w1.Start, v2, w2.Start)
		}
	})
}

func TestSuggestedWindowRevokedIsImmediate(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		nb, na, now := drawValidity(ht)
		w := SuggestedWindow(nb, na, now, true)
		if w.End.After(now) || !w.Start.Before(w.End) {
			ht.Fatalf("revoked window [%s, %s] is not immediate at %s", w.Start, w.End, now)
		}
		if w.RetryAfter < retryAfterFloor {
			ht.Fatalf("RetryAfter %s below floor", w.RetryAfter)
		}
	})
}

func TestRenewalInfoWindow(t *testing.T) {
	now := time.Date(2026, 9, 7, 12, 0, 0, 0, time.UTC)
	live := domain.Certificate{
		Serial: "aa", ARICertID: "AQ.AQ", Status: domain.CertActive,
		NotBefore: now.Add(-6 * time.Hour), NotAfter: now.Add(18 * time.Hour),
	}
	revoked := domain.Certificate{
		Serial: "bb", ARICertID: "AQ.Ag", Status: domain.CertRevoked,
		NotBefore: now.Add(-6 * time.Hour), NotAfter: now.Add(18 * time.Hour),
	}
	svc := &RenewalInfo{Certs: newFakeCertRepo(live, revoked), Now: func() time.Time { return now }}

	w, err := svc.Window(t.Context(), live.ARICertID)
	if err != nil {
		t.Fatal(err)
	}
	if want := SuggestedWindow(live.NotBefore, live.NotAfter, now, false); w != want {
		t.Fatalf("live window %+v, want %+v", w, want)
	}
	w, err = svc.Window(t.Context(), revoked.ARICertID)
	if err != nil {
		t.Fatal(err)
	}
	if !w.End.Equal(now) {
		t.Fatalf("revoked window ends %s, want now (%s)", w.End, now)
	}
	var nf port.NotFoundError
	if _, err = svc.Window(t.Context(), "AQ.Aw"); !errors.As(err, &nf) {
		t.Fatalf("unknown id: %v, want NotFoundError", err)
	}
}

func TestFillIssuedFields(t *testing.T) {
	ca := newTestCA(t)
	nb := time.Now().Truncate(time.Second)
	der, _ := ca.leaf(t, 77, nb, nb.Add(time.Hour))
	pemBytes := pemEncode(der)

	cert := domain.Certificate{Serial: "4d"}
	if err := fillIssuedFields(&cert, pemBytes); err != nil {
		t.Fatal(err)
	}
	if !cert.NotBefore.Equal(nb) || !cert.NotAfter.Equal(nb.Add(time.Hour)) {
		t.Fatalf("validity = [%s, %s], want [%s, %s]", cert.NotBefore, cert.NotAfter, nb, nb.Add(time.Hour))
	}
	if cert.ARICertID != "AQIDBA.TQ" {
		t.Fatalf("ARICertID = %q, want AQIDBA.TQ (AKI 01020304, serial 0x4d)", cert.ARICertID)
	}
	if err := fillIssuedFields(&cert, []byte("not pem")); err == nil {
		t.Fatal("garbage PEM accepted")
	}
}
