package renewal_test

import (
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/windows/internal/renewal"
)

// Bounded so that Sub never overflows time.Duration (about 292 years).
const (
	minUnix     = 0             // 1970
	maxUnix     = 4102444800    // 2100
	maxValidity = 10 * 365 * 24 // hours
)

func genTime(tc hegel.TestCase) time.Time {
	return time.Unix(hegel.Draw(tc, hegel.Integers[int64](minUnix, maxUnix)), 0).UTC()
}

// genValidity draws a certificate validity as (notBefore, notAfter) with a
// positive duration between one minute and ten years.
func genValidity(tc hegel.TestCase) (time.Time, time.Time) {
	notBefore := genTime(tc)
	validity := time.Duration(hegel.Draw(tc, hegel.Integers[int64](1, maxValidity*60))) * time.Minute
	return notBefore, notBefore.Add(validity)
}

func TestWindowOrdering(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		notBefore, notAfter := genValidity(ht)
		w := renewal.WindowFor(notBefore, notAfter)
		if w.Start.After(w.End) {
			ht.Fatalf("window start %v after end %v", w.Start, w.End)
		}
		if w.End.After(notAfter) {
			ht.Fatalf("window end %v after notAfter %v", w.End, notAfter)
		}
		validity := notAfter.Sub(notBefore)
		// The start is the later of "a third remains" and "four hours remain".
		wantLead := max(validity/3, 4*time.Hour)
		if got := notAfter.Sub(w.Start); got != wantLead {
			ht.Fatalf("start lead = %v, want %v (validity %v)", got, wantLead, validity)
		}
	})
}

func TestDueIsMonotoneAndBracketed(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		notBefore, notAfter := genValidity(ht)
		validity := notAfter.Sub(notBefore)
		now := genTime(ht)
		later := now.Add(time.Duration(hegel.Draw(ht, hegel.Integers[int64](0, maxValidity))) * time.Hour)

		// Monotone: once due, always due.
		if renewal.Due(notBefore, notAfter, now) && !renewal.Due(notBefore, notAfter, later) {
			ht.Fatalf("due at %v but not at later %v", now, later)
		}
		// Expired certificates are always due.
		if !renewal.Due(notBefore, notAfter, notAfter) {
			ht.Fatal("not due at notAfter")
		}
		// Never due while more than a third (and more than four hours) remains.
		if validity/3 >= 4*time.Hour {
			early := notBefore.Add(validity - validity/3 - time.Nanosecond)
			if renewal.Due(notBefore, notAfter, early) {
				ht.Fatalf("due at %v with more than a third of %v remaining", early, validity)
			}
		}
		// Due exactly when a third remains.
		if validity/3 >= 4*time.Hour && !renewal.Due(notBefore, notAfter, notAfter.Add(-validity/3)) {
			ht.Fatal("not due when exactly a third remains")
		}
	})
}

func TestInvalidValidityIsDue(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		notAfter := genTime(ht)
		notBefore := notAfter.Add(time.Duration(hegel.Draw(ht, hegel.Integers[int64](0, maxValidity))) * time.Hour)
		if !renewal.Due(notBefore, notAfter, genTime(ht).Add(-maxValidity*time.Hour)) {
			ht.Fatal("a certificate with non-positive validity must always be due")
		}
	})
}

// DaysLeft truncates toward zero: a span of -1 day + 1 hour is 0 days left,
// while +1 day + 1 hour is 1.
func TestDaysLeft(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		now := genTime(ht)
		days := hegel.Draw(ht, hegel.Integers(-4000, 4000))
		extra := time.Duration(hegel.Draw(ht, hegel.Integers[int64](0, 23))) * time.Hour
		notAfter := now.Add(time.Duration(days)*24*time.Hour + extra)
		want := days
		if days < 0 && extra > 0 {
			want = days + 1
		}
		if got := renewal.DaysLeft(notAfter, now); got != want {
			ht.Fatalf("DaysLeft = %d, want %d (days %d, extra %v)", got, want, days, extra)
		}
	})
}
