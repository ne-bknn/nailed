// Command nailed manages a TPM-backed PKCS#11 identity: generate a key, produce
// a CSR, import the signed certificate, and inspect status. It is the Linux
// counterpart of the macOS nailed CLI and shares its verbs.
package main

import (
	"fmt"
	"os"

	"github.com/ne-bknn/nailed/linux/identity"
)

const version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "status":
		err = cmdStatus(args)
	case "generate-identity":
		err = cmdGenerateIdentity(args)
	case "generate-csr":
		err = cmdGenerateCSR(args)
	case "import-certificate":
		err = cmdImportCertificate(args)
	case "enroll":
		err = cmdEnroll(args)
	case "export-certificate":
		err = cmdExportCertificate(args)
	case "delete-identity":
		err = cmdDeleteIdentity(args)
	case "version", "--version", "-v":
		fmt.Printf("nailed %s\n", version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "nailed: unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "nailed: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `nailed %s — TPM-backed PKCS#11 identity manager

Usage: nailed <command> [options]

Commands:
  status                          Show identity and certificate status
  generate-identity               Generate a new TPM key pair
  generate-csr <CN> [-o FILE]     Generate a Certificate Signing Request
  import-certificate <FILE>       Import a signed certificate (PEM or DER)
  enroll -ra <URL> [-tier T]      SSO login and certificate enrollment via the RA
  export-certificate [-o FILE]    Export the certificate in PEM format
  delete-identity [--force]       Delete the identity (irreversible)
  version                         Print version

The identity is stored in $NAILED_HOME (default ~/.config/nailed).
Run 'nailed <command> -h' for command-specific options.
`, version)
}

// openManager opens the identity Manager backed by the real TPM.
func openManager() (*identity.Manager, error) {
	return identity.Open("")
}
