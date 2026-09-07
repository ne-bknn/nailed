package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ne-bknn/nailed/enroll"
	"github.com/ne-bknn/nailed/linux/identity"
)

// renewDefaultTimeout bounds a renewal; there is no browser login in it.
const renewDefaultTimeout = 2 * time.Minute

// cmdRenew re-issues the certificate on the persisted ACME account with a
// fresh device-attest-01 (docs/ATTESTATION.md §5): no SSO. With -if-needed
// the RA's ARI window (or the last-third rule) decides; -before D also
// renews when less than D of validity remains. When the RA rejects the
// account the exit code is 3: run `nailed enroll` interactively.
func cmdRenew(args []string) error {
	fs := flag.NewFlagSet("renew", flag.ExitOnError)
	ifNeeded := fs.Bool("if-needed", false, "renew only when ARI or the validity rule says so")
	before := fs.Duration("before", 0, "also renew when less than this much validity remains (e.g. 72h)")
	pinFlag := fs.String("pin", "", "PIN for a PIN-protected key (insecure; prefer $NAILED_PIN)")
	timeout := fs.Duration("timeout", renewDefaultTimeout, "overall renewal timeout")
	_ = fs.Parse(args)

	m, err := openManager()
	if err != nil {
		return err
	}
	acct, key, certDER, err := lifecycleState(m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	if *ifNeeded || *before > 0 {
		due, why := renewalDue(ctx, acct.Directory, certDER, time.Now(), *before)
		if !due {
			fmt.Printf("Renewal not needed: %s\n", why)
			return nil
		}
		fmt.Fprintf(os.Stderr, "Renewing: %s\n", why)
	}
	if err = loginIfNeeded(m, *pinFlag); err != nil {
		return err
	}
	res, err := runOrder(ctx, m, acct.Directory, key, acct.URL, nil)
	if err != nil {
		if enroll.IsAccountRejected(err) {
			return fmt.Errorf("%w: the RA rejected the stored ACME account (%w)", errNeedsEnroll, err)
		}
		return err
	}
	return installAndReport(m, res, "", "Renewed")
}

// lifecycleState loads what renew and revoke need: the account, its key and
// the current certificate. Each missing piece maps to errNeedsEnroll.
func lifecycleState(m *identity.Manager) (identity.Account, crypto.Signer, []byte, error) {
	acct, key, err := m.Account()
	if err != nil {
		return identity.Account{}, nil, nil, fmt.Errorf("%w: %w", errNeedsEnroll, err)
	}
	if !m.HasDevice() {
		return identity.Account{}, nil, nil, fmt.Errorf("%w: %w", errNeedsEnroll, identity.ErrNoDevice)
	}
	if !m.HasAK() {
		return identity.Account{}, nil, nil, fmt.Errorf("%w: %w", errNeedsEnroll, identity.ErrNoAK)
	}
	certDER, err := m.Certificate()
	if err != nil {
		return identity.Account{}, nil, nil, fmt.Errorf("%w: %w", errNeedsEnroll, err)
	}
	return acct, key, certDER, nil
}

// renewalDue decides whether the certificate should be renewed now: the
// RA's ARI window when it serves one, else the last-third rule
// (enroll.NeedsRenewal); a transient ARI failure falls back to the validity
// rule rather than blocking renewal. A positive before adds a plain "less
// than this much validity left" trigger.
func renewalDue(
	ctx context.Context, directory string, certDER []byte, now time.Time, before time.Duration,
) (bool, string) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return true, "stored certificate does not parse: " + err.Error()
	}
	window, err := enroll.RenewalInfo(ctx, directory, certDER)
	var source string
	switch {
	case err == nil:
		source = fmt.Sprintf("ARI window %s – %s", window.Start.Format(time.RFC3339), window.End.Format(time.RFC3339))
	case errors.Is(err, enroll.ErrNoARI):
		window, source = nil, "no ARI; renewing in the last third of the validity"
	default:
		fmt.Fprintf(os.Stderr, "warning: renewal info unavailable (%v); using the validity rule\n", err)
		window, source = nil, "ARI unavailable; renewing in the last third of the validity"
	}
	return dueVerdict(now, cert.NotBefore, cert.NotAfter, window, before, source)
}

// dueVerdict is the pure part of renewalDue.
func dueVerdict(
	now, notBefore, notAfter time.Time, window *enroll.RenewalWindow, before time.Duration, source string,
) (bool, string) {
	left := notAfter.Sub(now).Round(time.Minute)
	if enroll.NeedsRenewal(now, notBefore, notAfter, window) {
		return true, fmt.Sprintf("%s; %s of validity left", source, left)
	}
	if before > 0 && left < before {
		return true, fmt.Sprintf("%s of validity left, less than -before %s", left, before)
	}
	return false, fmt.Sprintf("%s; %s of validity left", source, left)
}

// cmdRevoke revokes the current certificate through the persisted account
// (RFC 8555 §7.6) and removes it from the store.
func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	reason := fs.Int("reason", 0,
		"RFC 5280 CRLReason code (0 unspecified, 1 keyCompromise, 4 superseded, 5 cessationOfOperation)")
	timeout := fs.Duration("timeout", renewDefaultTimeout, "overall timeout")
	_ = fs.Parse(args)

	m, err := openManager()
	if err != nil {
		return err
	}
	acct, key, certDER, err := lifecycleState(m)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("stored certificate does not parse: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	if err := enroll.Revoke(ctx, acct.Directory, key, acct.URL, certDER, *reason); err != nil {
		if enroll.IsAccountRejected(err) {
			return fmt.Errorf("%w: the RA rejected the stored ACME account (%w)", errNeedsEnroll, err)
		}
		return err
	}
	if err := m.DeleteCertificate(); err != nil {
		return err
	}
	fmt.Printf("Revoked: %s (serial %x, reason %d); certificate removed from the store.\n",
		cert.Subject.CommonName, cert.SerialNumber, *reason)
	return nil
}
