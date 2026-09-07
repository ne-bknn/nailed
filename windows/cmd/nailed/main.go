//go:build windows

// Command nailed provisions a TPM-backed identity on Windows: a non-exportable
// P-256 key in the Platform Crypto Provider, a certificate in CurrentUser\My
// linked to it (so Schannel, OpenVPN and EAP-TLS use the key natively), and
// the RA enrollment lifecycle of docs/ATTESTATION.md §5. It shares its verbs
// with the Linux nailed CLI.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/ne-bknn/nailed/windows/internal/cngstore"
	"github.com/ne-bknn/nailed/windows/internal/identity"
)

const version = "0.2.0-dev"

// commands maps a verb to its implementation; version and help are handled
// inline because they do not return an error.
var commands = map[string]func(args []string) error{
	"status":             cmdStatus,
	"generate-identity":  cmdGenerateIdentity,
	"generate-csr":       cmdGenerateCSR,
	"import-certificate": cmdImportCertificate,
	"export-certificate": cmdExportCertificate,
	"delete-identity":    cmdDeleteIdentity,
	"enroll":             cmdEnroll,
	"renew":              cmdRenew,
	"revoke":             cmdRevoke,
	"enable-autorenew":   cmdEnableAutorenew,
	"disable-autorenew":  cmdDisableAutorenew,
	"attest-claim":       cmdAttestClaim,
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Printf("nailed %s\n", version)
		return
	case "help", "-h", "--help":
		usage()
		return
	}
	run, ok := commands[cmd]
	if !ok {
		fmt.Fprintf(os.Stderr, "nailed: unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err := run(args); err != nil {
		fmt.Fprintf(os.Stderr, "nailed: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `nailed %s — TPM-backed identity (Windows)

Usage: nailed <command> [options]

Identity:
  status                          Show key, certificate, account and device status
  generate-identity [-force]      Generate a non-exportable P-256 key in the TPM
  generate-csr <CN> [-o FILE]     Generate a Certificate Signing Request
  import-certificate <FILE>       Install a certificate (PEM or DER) for the key
  export-certificate [-o FILE]    Export the certificate in PEM format
  delete-identity [-force]        Delete the key, its certificate and all records

Enrollment (docs/ATTESTATION.md §5):
  enroll -ra <URL> [-tier T]      SSO login and certificate enrollment via the RA
  renew [-if-needed]              Re-enroll when less than a third of the validity remains
  revoke [-reason N]              Revoke the certificate (RFC 8555 §7.6, signed by the TPM key)
  enable-autorenew                Schedule hourly 'nailed renew -if-needed' (Task Scheduler)
  disable-autorenew               Remove the scheduled task

Attestation spike (not wired into enroll):
  attest-claim -o FILE [-type platform|subject|authority] [-nonce HEX] [-aik NAME] [-create-aik]

  version                         Print version

Key container: %q in the Microsoft Platform Crypto Provider (CurrentUser).
Records: %%LOCALAPPDATA%%\nailed (override with NAILED_HOME).
Run 'nailed <command> -h' for command-specific options.
`, version, cngstore.DefaultKeyName)
}

// openManager opens the identity Manager with the default records directory.
func openManager() (*identity.Manager, error) {
	return identity.Open("")
}

// requireIdentity opens the Manager and fails when no key exists.
func requireIdentity() (*identity.Manager, error) {
	m, err := openManager()
	if err != nil {
		return nil, err
	}
	present, err := m.Exists()
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, errors.New("no identity — run 'nailed generate-identity' first")
	}
	return m, nil
}
