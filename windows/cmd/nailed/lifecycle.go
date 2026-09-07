//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/ne-bknn/nailed/windows/internal/renewal"
)

const (
	// Task Scheduler path of the renewal task.
	taskName = `nailed\renew`
	// Bound on one schtasks invocation.
	schtasksTimeout = 30 * time.Second
)

// cmdRenew re-enrolls the identity. With -if-needed it only acts inside the
// renewal window of docs/ATTESTATION.md §5 (less than a third of the
// validity left), which is what the scheduled task runs hourly.
//
// TODO(enroll-api): renewal is meant to be newOrder on the persisted account
// (AccountKey + AccountURL, no SSO). Until Input/Result carry the account URL,
// a due renewal is a full enrollment including the browser login.
func cmdRenew(args []string) error {
	fs := flag.NewFlagSet("renew", flag.ExitOnError)
	ifNeeded := fs.Bool("if-needed", false, "only renew when less than a third of the validity remains")
	ra := fs.String("ra", "", "RA base URL (default: ra_url from device.json)")
	tier := fs.String("tier", "", "assurance tier (default: tier from acme-account.json)")
	chainOut := fs.String("chain-out", "", "also write the full PEM chain to FILE")
	timeout := fs.Duration("timeout", enrollDefaultTimeout, "overall timeout (includes the browser login)")
	_ = fs.Parse(args)

	m, err := requireIdentity()
	if err != nil {
		return err
	}
	st, err := m.Status()
	if err != nil {
		return err
	}
	if !st.HasCertificate {
		return errors.New("no certificate to renew — run 'nailed enroll -ra <URL>'")
	}
	now := time.Now()
	if *ifNeeded && !renewal.Due(st.NotBefore, st.NotAfter, now) {
		w := renewal.WindowFor(st.NotBefore, st.NotAfter)
		fmt.Printf("Renewal not due: expires %s (%d days left), window opens %s\n",
			st.NotAfter.UTC().Format(time.RFC3339), renewal.DaysLeft(st.NotAfter, now),
			w.Start.UTC().Format(time.RFC3339))
		return nil
	}

	raURL := *ra
	if raURL == "" && st.HasDevice {
		raURL = st.Device.RAURL
	}
	if raURL == "" {
		return errors.New("renew needs -ra <URL>: no device record with an RA URL")
	}
	t := *tier
	if t == "" && st.HasAccount {
		t = st.Account.Tier
	}
	if t == "" {
		t = defaultTier
	}

	fmt.Fprintln(os.Stderr,
		"Renewing via a full enrollment (SSO login required until the persisted-account API lands) ...")
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	return enrollFlow(ctx, m, raURL, t, *chainOut)
}

// cmdRevoke revokes the installed certificate with an RFC 8555 §7.6
// revokeCert signed by the certificate's own key (JWS "jwk"), which docs §5
// lists next to the account path and which needs no account URL. The TPM
// signs the JWS; x/crypto/acme re-encodes its DER ECDSA output to R‖S.
//
// TODO(enroll-api): add the account-key path (kid = records.Account.URL) once
// the URL is persisted; it lets a device revoke without touching the TPM.
func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	reason := fs.Int("reason", int(acme.CRLReasonUnspecified),
		"RFC 5280 CRLReason (0 unspecified, 1 keyCompromise, 4 superseded, 5 cessationOfOperation)")
	directory := fs.String("directory", "", "ACME directory URL (default: directory from acme-account.json)")
	keep := fs.Bool("keep", false, "keep the revoked certificate in the store")
	timeout := fs.Duration("timeout", enrollHTTPTimeout, "overall timeout")
	_ = fs.Parse(args)

	m, err := requireIdentity()
	if err != nil {
		return err
	}
	der, err := m.Certificate()
	if err != nil {
		return err
	}
	dir := *directory
	if dir == "" {
		acc, rerr := m.Records().ReadAccount()
		if rerr != nil {
			return fmt.Errorf("revoke needs -directory <URL>: no account record (%w)", rerr)
		}
		dir = acc.Directory
	}
	signer, err := m.Signer()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	cl := &acme.Client{DirectoryURL: dir, HTTPClient: &http.Client{Timeout: enrollHTTPTimeout}}
	if err = cl.RevokeCert(ctx, signer, der, acme.CRLReasonCode(*reason)); err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	fmt.Printf("Revoked (reason %d) via %s\n", *reason, dir)
	if *keep {
		return nil
	}
	n, err := m.DeleteCertificate()
	if err != nil {
		return err
	}
	fmt.Printf("Removed %d certificate(s) from CurrentUser\\My; the identity key and records are kept.\n", n)
	return nil
}

// cmdEnableAutorenew registers an hourly Task Scheduler task that runs
// `nailed renew -if-needed` as the current user, interactive only (the task
// needs the user's key store and, until SSO-less renewal lands, a browser):
//
//	schtasks /Create /F /SC HOURLY /MO 1 /TN nailed\renew /TR "\"<nailed.exe>\" renew -if-needed"
func cmdEnableAutorenew(args []string) error {
	fs := flag.NewFlagSet("enable-autorenew", flag.ExitOnError)
	_ = fs.Parse(args)

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate nailed.exe: %w", err)
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return fmt.Errorf("locate nailed.exe: %w", err)
	}
	// Plain concatenation: %q would escape the backslashes of a Windows path.
	task := `"` + exe + `" renew -if-needed`
	argv := []string{"/Create", "/F", "/SC", "HOURLY", "/MO", "1", "/TN", taskName, "/TR", task}
	if err := runSchtasks(argv); err != nil {
		return err
	}
	fmt.Printf("Scheduled hourly renewal check as task %s:\n  %s\n", taskName, task)
	return nil
}

// cmdDisableAutorenew removes the task: schtasks /Delete /F /TN nailed\renew.
func cmdDisableAutorenew(args []string) error {
	fs := flag.NewFlagSet("disable-autorenew", flag.ExitOnError)
	_ = fs.Parse(args)
	if err := runSchtasks([]string{"/Delete", "/F", "/TN", taskName}); err != nil {
		return err
	}
	fmt.Printf("Removed task %s.\n", taskName)
	return nil
}

// runSchtasks invokes schtasks.exe and surfaces its output on failure. The
// exact command line is printed so it can be reproduced by hand.
func runSchtasks(argv []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), schtasksTimeout)
	defer cancel()
	fmt.Fprintf(os.Stderr, "schtasks %s\n", strings.Join(argv, " "))
	//nolint:gosec // G204: fixed schtasks binary; the task command is built from os.Executable, not user input
	out, err := exec.CommandContext(ctx, "schtasks", argv...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
