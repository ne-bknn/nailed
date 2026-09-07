//go:build windows

package main

import (
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ne-bknn/nailed/windows/internal/cngstore"
	"github.com/ne-bknn/nailed/windows/internal/identity"
	"github.com/ne-bknn/nailed/windows/internal/renewal"
)

const (
	pemCertificate = "CERTIFICATE"
	pemCSR         = "CERTIFICATE REQUEST"
	outFilePerm    = 0o600
)

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	_ = fs.Parse(args)

	m, err := openManager()
	if err != nil {
		return err
	}
	st, err := m.Status()
	if err != nil {
		return err
	}

	fmt.Printf("Provider:    %s\n", cngstore.ProviderPlatform)
	fmt.Printf("Container:   %s\n", m.KeyName())
	fmt.Printf("Records:     %s\n", m.Dir())
	if st.HasIdentity {
		printKey(st)
	} else {
		fmt.Println("Identity:    none (run 'nailed generate-identity')")
	}
	printCertificate(st)
	printRecords(st)
	return nil
}

func printKey(st identity.Status) {
	fmt.Println("Identity:    present")
	switch {
	case !st.HardwareKnown:
		fmt.Println("TPM-backed:  unknown (NCRYPT_IMPL_TYPE unavailable)")
	case st.HardwareBacked:
		fmt.Println("TPM-backed:  yes (hardware)")
	default:
		fmt.Println("TPM-backed:  NO (software provider!)")
	}
	if st.PublicKey != nil {
		if point, err := st.PublicKey.Bytes(); err == nil {
			fmt.Printf("Public key:  %s (%s)\n", hex.EncodeToString(point), st.PublicKey.Curve.Params().Name)
		}
	}
}

func printCertificate(st identity.Status) {
	if !st.HasCertificate {
		fmt.Println("Certificate: none (run 'nailed enroll' or 'nailed import-certificate')")
		return
	}
	fmt.Printf("Certificate: present — %s\n", st.CertSubject)
	fmt.Printf("  Issuer:      %s\n", st.CertIssuer)
	now := time.Now()
	days := renewal.DaysLeft(st.NotAfter, now)
	switch {
	case now.After(st.NotAfter):
		fmt.Printf("  Not after:   %s (EXPIRED)\n", st.NotAfter.UTC().Format(time.RFC3339))
	case renewal.Due(st.NotBefore, st.NotAfter, now):
		fmt.Printf("  Not after:   %s (%d days left — renewal due)\n", st.NotAfter.UTC().Format(time.RFC3339), days)
	default:
		fmt.Printf("  Not after:   %s (%d days left)\n", st.NotAfter.UTC().Format(time.RFC3339), days)
	}
	fmt.Printf("  Thumbprint:  %s\n", st.Thumbprint)
	fmt.Printf("  OpenVPN:     cryptoapicert \"THUMB:%s\"\n", st.Thumbprint)
	if st.HasIdentity && !st.CertMatchesKey {
		fmt.Println("  Key match:   NO — linked to the container, but the key was regenerated since")
	}
}

func printRecords(st identity.Status) {
	if st.HasAccount {
		url := st.Account.URL
		if url == "" {
			url = "not yet available" // TODO(enroll-api): Result.AccountURL
		}
		fmt.Printf("Account:     persisted — tier %s, directory %s, created %s\n",
			st.Account.Tier, st.Account.Directory, st.Account.CreatedAt.UTC().Format(time.RFC3339))
		fmt.Printf("  URL (kid):   %s\n", url)
	} else {
		fmt.Println("Account:     none (run 'nailed enroll')")
	}
	if st.HasDevice {
		fmt.Printf("Device:      hardware-module %s (RA %s)\n", st.Device.HardwareModule, st.Device.RAURL)
		if st.Device.DeviceID != "" {
			fmt.Printf("  Registered:  yes — device %s at %s\n",
				st.Device.DeviceID, st.Device.RegisteredAt.UTC().Format(time.RFC3339))
		} else {
			fmt.Println("  Registered:  no (TPM registration, docs/ATTESTATION.md §3, not yet available)")
		}
	} else {
		fmt.Println("Device:      none")
	}
}

func cmdGenerateIdentity(args []string) error {
	fs := flag.NewFlagSet("generate-identity", flag.ExitOnError)
	force := fs.Bool("force", false, "overwrite an existing identity (its certificate is removed)")
	_ = fs.Parse(args)

	m, err := openManager()
	if err != nil {
		return err
	}
	if err := m.Generate(*force); err != nil {
		return err
	}
	fmt.Println("Generated TPM-backed identity.")
	fmt.Println("Next: nailed enroll -ra <URL>   (or nailed generate-csr <CN> -o request.csr)")
	return nil
}

func cmdGenerateCSR(args []string) error {
	fs := flag.NewFlagSet("generate-csr", flag.ExitOnError)
	out := fs.String("o", "", "write the CSR to FILE instead of stdout")
	cn, err := parseOnePositional(fs, args, "generate-csr requires a common name: nailed generate-csr <CN>")
	if err != nil {
		return err
	}
	m, err := requireIdentity()
	if err != nil {
		return err
	}
	der, err := m.CSR(cn)
	if err != nil {
		return err
	}
	return writeOut(*out, pem.EncodeToMemory(&pem.Block{Type: pemCSR, Bytes: der}))
}

func cmdImportCertificate(args []string) error {
	fs := flag.NewFlagSet("import-certificate", flag.ExitOnError)
	file, err := parseOnePositional(fs, args, "import-certificate requires a file: nailed import-certificate <FILE>")
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(file) //nolint:gosec // G304,G703: user-supplied path is the point of import-certificate
	if err != nil {
		return err
	}
	der, err := toDER(raw)
	if err != nil {
		return err
	}
	m, err := requireIdentity()
	if err != nil {
		return err
	}
	if err := m.ImportCertificate(der); err != nil {
		return err
	}
	fmt.Printf("Certificate imported into CurrentUser\\My (thumbprint %s).\n", cngstore.Thumbprint(der))
	return nil
}

func cmdExportCertificate(args []string) error {
	fs := flag.NewFlagSet("export-certificate", flag.ExitOnError)
	out := fs.String("o", "", "write the certificate to FILE instead of stdout")
	_ = fs.Parse(args)

	m, err := openManager()
	if err != nil {
		return err
	}
	der, err := m.Certificate()
	if err != nil {
		return err
	}
	return writeOut(*out, pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: der}))
}

func cmdDeleteIdentity(args []string) error {
	fs := flag.NewFlagSet("delete-identity", flag.ExitOnError)
	force := fs.Bool("force", false, "do not error if no identity exists")
	_ = fs.Parse(args)

	m, err := openManager()
	if err != nil {
		return err
	}
	if err := m.Delete(*force); err != nil {
		return err
	}
	fmt.Println("Identity, certificate and records deleted.")
	return nil
}

// Helpers shared by the commands.

// parseOnePositional parses fs but tolerates flags on either side of a single
// required positional argument, which the stdlib flag package otherwise
// rejects (it stops at the first non-flag token).
func parseOnePositional(fs *flag.FlagSet, args []string, missingMsg string) (string, error) {
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) < 1 {
		return "", errors.New(missingMsg)
	}
	val := rest[0]
	_ = fs.Parse(rest[1:]) // pick up any flags that followed the positional
	return val, nil
}

// toDER returns the DER bytes of a certificate provided as PEM or raw DER.
func toDER(raw []byte) ([]byte, error) {
	if block, _ := pem.Decode(raw); block != nil {
		if block.Type != pemCertificate {
			return nil, fmt.Errorf("expected a CERTIFICATE PEM block, got %q", block.Type)
		}
		return block.Bytes, nil
	}
	return raw, nil // assume DER
}

// writeOut writes data to path, or to stdout when path is empty.
func writeOut(path string, data []byte) error {
	if path == "" {
		_, err := os.Stdout.Write(data)
		return err
	}
	if err := os.WriteFile(path, data, outFilePerm); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", path)
	return nil
}
