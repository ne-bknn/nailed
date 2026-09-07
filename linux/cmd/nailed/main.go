// Command nailed manages a TPM-backed PKCS#11 identity: generate a key,
// enroll it with the RA (SSO + TPM attestation), renew and revoke the
// certificate, and inspect status. It is the Linux counterpart of the macOS
// nailed CLI and shares its verbs.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/ne-bknn/nailed/linux/identity"
)

const version = "0.2.0-dev"

// Exit codes: exitNeedsEnroll tells a caller (the renewal timer, a script)
// that the stored lifecycle state is gone and an interactive `nailed enroll`
// is required.
const (
	exitError       = 1
	exitUsage       = 2
	exitNeedsEnroll = 3
)

// errNeedsEnroll marks failures that only `nailed enroll` (SSO) can fix.
var errNeedsEnroll = errors.New("run 'nailed enroll -ra <URL>'")

// commands maps verbs to their implementations.
var commands = map[string]func(args []string) error{
	"status":             cmdStatus,
	"generate-identity":  cmdGenerateIdentity,
	"generate-csr":       cmdGenerateCSR,
	"import-certificate": cmdImportCertificate,
	"enroll":             cmdEnroll,
	"renew":              cmdRenew,
	"revoke":             cmdRevoke,
	"enable-autorenew":   cmdEnableAutorenew,
	"disable-autorenew":  cmdDisableAutorenew,
	"export-certificate": cmdExportCertificate,
	"delete-identity":    cmdDeleteIdentity,
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(exitUsage)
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
		os.Exit(exitUsage)
	}

	if err := run(args); err != nil {
		fmt.Fprintf(os.Stderr, "nailed: %v\n", err)
		if errors.Is(err, errNeedsEnroll) {
			os.Exit(exitNeedsEnroll)
		}
		os.Exit(exitError)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `nailed %s — TPM-backed PKCS#11 identity manager

Usage: nailed <command> [options]

Commands:
  status                          Show identity, certificate, device and account status
  generate-identity               Generate a new TPM key pair
  generate-csr <CN> [-o FILE]     Generate a Certificate Signing Request
  import-certificate <FILE>       Import a signed certificate (PEM or DER)
  enroll -ra <URL> [-tier T]      SSO login, TPM attestation and certificate enrollment
  renew [-if-needed] [-before D]  Renew the certificate on the stored account (no SSO)
  revoke [-reason N]              Revoke the certificate via the stored account
  enable-autorenew                Install and start the hourly systemd user renewal timer
  disable-autorenew               Stop and remove the renewal timer
  export-certificate [-o FILE]    Export the certificate in PEM format
  delete-identity [--force]       Delete the identity and every record (irreversible)
  version                         Print version

The identity is stored in $NAILED_HOME (default ~/.config/nailed).
Exit codes: 0 ok, 1 error, 2 usage, 3 an interactive 'nailed enroll' is needed.
Run 'nailed <command> -h' for command-specific options.
`, version)
}

// openManager opens the identity Manager backed by the real TPM.
func openManager() (*identity.Manager, error) {
	return identity.Open("")
}
