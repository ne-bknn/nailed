//go:build windows

// Command nailed provisions a TPM-backed identity on Windows: a non-exportable
// P-256 key in the Platform Crypto Provider plus (later phases) a linked
// certificate in the user's store. Phase 1 covers key generation, status, CSR,
// and deletion.
package main

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/ne-bknn/nailed/windows/internal/cngstore"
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
		err = cmdGenerate(args)
	case "generate-csr":
		err = cmdCSR(args)
	case "delete-identity":
		err = cmdDelete(args)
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
	fmt.Fprintf(os.Stderr, `nailed %s — TPM-backed identity (Windows)

Usage: nailed <command> [options]

Commands:
  status                          Show identity status (TPM-backed key, public key)
  generate-identity [-force]      Generate a non-exportable P-256 key in the TPM
  generate-csr <CN> [-o FILE]     Generate a Certificate Signing Request
  delete-identity                 Delete the identity key
  version                         Print version

Key container: %q in the Microsoft Platform Crypto Provider (CurrentUser).
`, version, cngstore.DefaultKeyName)
}

func cmdStatus(_ []string) error {
	key := cngstore.DefaultKeyName
	present, err := cngstore.Exists(key)
	if err != nil {
		return err
	}
	fmt.Printf("Provider:    %s\n", cngstore.ProviderPlatform)
	fmt.Printf("Container:   %s\n", key)
	if !present {
		fmt.Println("Identity:    none (run 'nailed generate-identity')")
		return nil
	}
	fmt.Println("Identity:    present")

	if hw, err := cngstore.HardwareBacked(key); err == nil {
		if hw {
			fmt.Println("TPM-backed:  yes (hardware)")
		} else {
			fmt.Println("TPM-backed:  NO (software provider!)")
		}
	}
	if pub, err := cngstore.PublicKey(key); err == nil {
		if point, err := pub.Bytes(); err == nil {
			fmt.Printf("Public key:  %s (%s)\n", hex.EncodeToString(point), pub.Curve.Params().Name)
		}
	}
	return nil
}

func cmdGenerate(args []string) error {
	force := hasFlag(args, "-force")
	key := cngstore.DefaultKeyName
	if !force {
		if present, err := cngstore.Exists(key); err != nil {
			return err
		} else if present {
			return errors.New("identity already exists (use -force to overwrite)")
		}
	}
	if err := cngstore.Generate(key, force); err != nil {
		return err
	}
	fmt.Println("Generated TPM-backed identity.")
	fmt.Println("Next: nailed generate-csr <CN> -o request.csr")
	return nil
}

func cmdCSR(args []string) error {
	var cn, out string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-o":
			if i+1 < len(args) {
				out = args[i+1]
				i++
			}
		default:
			if cn == "" {
				cn = args[i]
			}
		}
	}
	if cn == "" {
		return errors.New("generate-csr requires a common name: nailed generate-csr <CN>")
	}

	signer, err := cngstore.NewSigner(cngstore.DefaultKeyName)
	if err != nil {
		return err
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: cn},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, signer)
	if err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if out == "" {
		_, err = os.Stdout.Write(pemBytes)
		return err
	}
	//nolint:gosec // G703: out is the user-supplied -o CLI argument; the CLI's own caller chooses the path
	if err := os.WriteFile(out, pemBytes, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", out)
	return nil
}

func cmdDelete(_ []string) error {
	if err := cngstore.Delete(cngstore.DefaultKeyName); err != nil {
		return err
	}
	fmt.Println("Identity deleted.")
	return nil
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}
