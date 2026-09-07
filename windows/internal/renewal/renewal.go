// Package renewal is the client-side renewal rule of docs/ATTESTATION.md §5:
// renew when less than a third of the validity remains, which is also the
// start of the RA's ARI window [notAfter − max(validity/3, 4h), notAfter −
// max(validity/6, 1h)]. Pure and build-neutral so the scheduled
// `nailed renew -if-needed` decision is testable on Linux.
package renewal

import "time"

const (
	startFraction = 3 // window start: a third of the validity before notAfter
	endFraction   = 6 // window end: a sixth of the validity before notAfter
	minStartLead  = 4 * time.Hour
	minEndLead    = 1 * time.Hour
	hoursPerDay   = 24
)

// Window is the RA's renewal window for one certificate.
type Window struct {
	Start time.Time
	End   time.Time
}

// WindowFor computes the ARI-style window from the certificate validity. A
// certificate that is not valid for a positive duration gets an immediate
// window (Start == End == notAfter, already in the past for such a cert).
func WindowFor(notBefore, notAfter time.Time) Window {
	validity := notAfter.Sub(notBefore)
	if validity <= 0 {
		return Window{Start: notAfter, End: notAfter}
	}
	return Window{
		Start: notAfter.Add(-max(validity/startFraction, minStartLead)),
		End:   notAfter.Add(-max(validity/endFraction, minEndLead)),
	}
}

// Due reports whether the certificate should be renewed at now: the window
// has started, the certificate has expired, or its validity is not a
// positive span (a broken certificate is replaced immediately).
func Due(notBefore, notAfter, now time.Time) bool {
	if !notAfter.After(notBefore) {
		return true
	}
	return !now.Before(WindowFor(notBefore, notAfter).Start)
}

// DaysLeft is the whole number of days until notAfter, negative once expired.
func DaysLeft(notAfter, now time.Time) int {
	return int(notAfter.Sub(now).Hours() / hoursPerDay)
}
