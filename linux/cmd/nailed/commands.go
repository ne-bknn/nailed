package main

import (
	"bytes"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/ne-bknn/nailed/linux/identity"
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

	fmt.Printf("Store:       %s\n", m.Dir())
	if !st.HasIdentity {
		fmt.Println("Identity:    none (run 'nailed generate-identity')")
		printLifecycleStatus(st)
		return nil
	}
	fmt.Println("Identity:    present")
	switch st.KeyType {
	case identity.PIN:
		fmt.Println("Key type:    pin (application-password)")
	default:
		fmt.Println("Key type:    no-auth (user-presence)")
	}
	if st.PublicKey != nil {
		point, err := st.PublicKey.Bytes()
		if err != nil {
			return fmt.Errorf("encode public key: %w", err)
		}
		fmt.Printf("Public key:  %s (%s)\n", hex.EncodeToString(point), st.PublicKey.Curve.Params().Name)
	}
	if st.HasCertificate {
		fmt.Printf("Certificate: present — %s\n", st.CertSubject)
		fmt.Printf("Validity:    %s → %s (%s)\n",
			st.CertNotBefore.Format(time.RFC3339), st.CertNotAfter.Format(time.RFC3339),
			daysLeft(time.Now(), st.CertNotAfter))
	} else {
		fmt.Println("Certificate: none")
	}
	printLifecycleStatus(st)
	return nil
}

// printLifecycleStatus prints the attestation and ACME records, which exist
// independently of the leaf key.
func printLifecycleStatus(st identity.Status) {
	if st.HasAK {
		fmt.Printf("Attestation: AK present — hardware-module %s\n", st.HardwareModule)
	} else {
		fmt.Println("Attestation: no AK (created by 'nailed enroll')")
	}
	if st.HasDevice {
		fmt.Printf("Device:      registered with %s (id %s, %s)\n",
			st.Device.RAURL, st.Device.DeviceID, st.Device.RegisteredAt.Format(time.RFC3339))
	} else {
		fmt.Println("Device:      not registered")
	}
	if st.HasAccount {
		fmt.Printf("ACME acct:   %s (%s, directory %s)\n", st.Account.URL, st.Account.Tier, st.Account.Directory)
	} else {
		fmt.Println("ACME acct:   none (renewal needs 'nailed enroll' first)")
	}
}

// daysLeft describes how far notAfter is from now, in whole days.
func daysLeft(now, notAfter time.Time) string {
	const day = 24 * time.Hour
	left := notAfter.Sub(now)
	if left < 0 {
		return fmt.Sprintf("expired %d days ago", int(-left/day))
	}
	return fmt.Sprintf("%d days left", int(left/day))
}

func cmdGenerateIdentity(args []string) error {
	fs := flag.NewFlagSet("generate-identity", flag.ExitOnError)
	pinFlag := fs.String("pin", "", "set the key PIN inline (insecure; prefer -pin-prompt)")
	pinPrompt := fs.Bool("pin-prompt", false, "prompt for a PIN; without this (or -pin) the key has no PIN")
	force := fs.Bool("force", false, "overwrite an existing identity")
	_ = fs.Parse(args)

	pin, err := pinForGenerate(*pinFlag, *pinPrompt)
	if err != nil {
		return err
	}

	m, err := openManager()
	if err != nil {
		return err
	}
	if err := m.Generate(identity.GenerateOpts{PIN: pin, Force: *force}); err != nil {
		return err
	}

	if len(pin) > 0 {
		fmt.Println("Generated PIN-protected identity.")
	} else {
		fmt.Println("Generated identity (no PIN).")
	}
	fmt.Println("Next: nailed generate-csr <CN> -o request.csr")
	return nil
}

func cmdGenerateCSR(args []string) error {
	fs := flag.NewFlagSet("generate-csr", flag.ExitOnError)
	out := fs.String("o", "", "write the CSR to FILE instead of stdout")
	pinFlag := fs.String("pin", "", "PIN for a PIN-protected key (insecure; prefer prompt)")
	cn, err := parseOnePositional(fs, args, "generate-csr requires a common name: nailed generate-csr <CN>")
	if err != nil {
		return err
	}

	m, err := openManager()
	if err != nil {
		return err
	}
	if err = loginIfNeeded(m, *pinFlag); err != nil {
		return err
	}

	der, err := m.CSR(cn)
	if err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	return writeOut(*out, pemBytes)
}

func cmdImportCertificate(args []string) error {
	fs := flag.NewFlagSet("import-certificate", flag.ExitOnError)
	file, err := parseOnePositional(fs, args, "import-certificate requires a file: nailed import-certificate <FILE>")
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(file) //nolint:gosec // G304: user-supplied path is the point of import-certificate
	if err != nil {
		return err
	}
	der, err := toDER(raw)
	if err != nil {
		return err
	}

	m, err := openManager()
	if err != nil {
		return err
	}
	if err := m.ImportCertificate(der); err != nil {
		return err
	}
	fmt.Println("Certificate imported.")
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
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return writeOut(*out, pemBytes)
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
	fmt.Println("Identity deleted.")
	return nil
}

// Helpers used by the commands above.

// parseOnePositional parses fs but tolerates flags appearing on either side of a
// single required positional argument, which the stdlib flag package otherwise
// rejects (it stops at the first non-flag token). Returns the positional value.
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

// pinForGenerate resolves the PIN for a new key: -pin flag, then $NAILED_PIN,
// then (only if requested) an interactive confirmed prompt; otherwise nil
// (no-auth key).
func pinForGenerate(pinFlag string, prompt bool) ([]byte, error) {
	if pinFlag != "" {
		return []byte(pinFlag), nil
	}
	if env := os.Getenv("NAILED_PIN"); env != "" {
		return []byte(env), nil
	}
	if !prompt {
		return nil, nil
	}
	p1, err := promptPIN("Enter new PIN: ")
	if err != nil {
		return nil, err
	}
	p2, err := promptPIN("Confirm PIN:  ")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p1, p2) {
		return nil, errors.New("PINs do not match")
	}
	if len(p1) == 0 {
		return nil, errors.New("empty PIN")
	}
	return p1, nil
}

// loginIfNeeded logs in when the identity is PIN-protected, sourcing the PIN
// from the flag, $NAILED_PIN, or an interactive prompt.
func loginIfNeeded(m *identity.Manager, pinFlag string) error {
	kt, err := m.KeyType()
	if err != nil {
		return err
	}
	if kt != identity.PIN {
		return nil
	}

	pin := []byte(pinFlag)
	if len(pin) == 0 {
		if env := os.Getenv("NAILED_PIN"); env != "" {
			pin = []byte(env)
		} else {
			if pin, err = promptPIN("Enter PIN: "); err != nil {
				return err
			}
		}
	}
	return m.Login(pin)
}

// promptPIN reads a PIN without echoing if stdin is a terminal, otherwise reads
// a line from stdin (for piped input).
func promptPIN(label string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, label)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return b, err
	}
	var line string
	if _, err := fmt.Fscanln(os.Stdin, &line); err != nil {
		return nil, err
	}
	return []byte(line), nil
}

// toDER returns the DER bytes of a certificate provided as PEM or raw DER.
func toDER(raw []byte) ([]byte, error) {
	if block, _ := pem.Decode(raw); block != nil {
		if block.Type != "CERTIFICATE" {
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
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", path)
	return nil
}
