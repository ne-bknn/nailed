// Package records persists the lifecycle state of a nailed identity that is
// neither the key nor the certificate: the software ACME account key, the
// account record, the device record and the issued chain
// (docs/ATTESTATION.md §5 and §7). On Windows the key lives in the TPM and
// the certificate in the CurrentUser\My store, so the records directory —
// %LOCALAPPDATA%\nailed — holds only these four files:
//
//	acme-account.key   PKCS#8 PEM, the ACME account key (software, P-256)
//	acme-account.json  {"url","directory","tier","created_at"}
//	device.json        {"hardware_module","device_id","ra_url","registered_at"}
//	chain.pem          the issued chain, leaf first
//
// The JSON shapes mirror the Linux store so the RA-facing contract is the
// same on both platforms. The package carries no build tag: the encodings and
// the path rules are pure and are property-tested on Linux.
package records

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// File names inside the records directory.
const (
	AccountKeyFile = "acme-account.key"
	AccountFile    = "acme-account.json"
	DeviceFile     = "device.json"
	ChainFile      = "chain.pem"

	// DirName is the directory created under %LOCALAPPDATA% (or the
	// fallback base directory).
	DirName = "nailed"
)

// PEM block types.
const (
	pemPrivateKey  = "PRIVATE KEY"
	pemCertificate = "CERTIFICATE"
)

// Sentinel errors.
var (
	// ErrInvalidRecord wraps every decoding failure of a JSON or PEM record.
	ErrInvalidRecord = errors.New("records: invalid record")
	// ErrNotFound is returned when a record file does not exist.
	ErrNotFound = errors.New("records: not found")
)

// Account is acme-account.json: the persisted ACME account
// (docs/ATTESTATION.md §5 "Account persistence"). URL is the account's kid;
// it stays empty until the enroll API exposes it (TODO(enroll-api)).
type Account struct {
	URL       string    `json:"url"`
	Directory string    `json:"directory"`
	Tier      string    `json:"tier"`
	CreatedAt time.Time `json:"created_at"`
}

// Validate checks the fields enrollment always knows. URL may be empty.
func (a Account) Validate() error {
	if a.Directory == "" {
		return fmt.Errorf("%w: account without directory", ErrInvalidRecord)
	}
	if a.Tier == "" {
		return fmt.Errorf("%w: account without tier", ErrInvalidRecord)
	}
	return nil
}

// Device is device.json: the device identity the RA knows this machine by
// (docs/ATTESTATION.md §2 identifier, §3 registration). DeviceID stays empty
// until the TPM registration flow (§3) has run.
type Device struct {
	HardwareModule string    `json:"hardware_module"`
	DeviceID       string    `json:"device_id"`
	RAURL          string    `json:"ra_url"`
	RegisteredAt   time.Time `json:"registered_at"`
}

// Validate checks that the record names a hardware module.
func (d Device) Validate() error {
	if d.HardwareModule == "" {
		return fmt.Errorf("%w: device without hardware_module", ErrInvalidRecord)
	}
	return nil
}

// Env is the part of the process environment that path resolution reads.
type Env struct {
	// NailedHome is $NAILED_HOME: an explicit override, for tests and for
	// parity with the Linux agent.
	NailedHome string
	// LocalAppData is %LOCALAPPDATA%, the per-user, non-roaming base.
	LocalAppData string
}

// Resolve returns the records directory for env: $NAILED_HOME as is, else
// %LOCALAPPDATA%\nailed, else fallback()\nailed (os.UserConfigDir on the
// real system, which is %AppData% on Windows).
func Resolve(env Env, fallback func() (string, error)) (string, error) {
	if env.NailedHome != "" {
		return env.NailedHome, nil
	}
	if env.LocalAppData != "" {
		return filepath.Join(env.LocalAppData, DirName), nil
	}
	base, err := fallback()
	if err != nil {
		return "", fmt.Errorf("resolve records directory: %w", err)
	}
	return filepath.Join(base, DirName), nil
}

// DefaultDir resolves the records directory from the real environment.
func DefaultDir() (string, error) {
	return Resolve(Env{
		NailedHome:   os.Getenv("NAILED_HOME"),
		LocalAppData: os.Getenv("LOCALAPPDATA"),
	}, os.UserConfigDir)
}

// EncodeAccount renders the account record as indented JSON.
func EncodeAccount(a Account) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return marshal(a)
}

// DecodeAccount parses and validates an account record.
func DecodeAccount(data []byte) (Account, error) {
	var a Account
	if err := unmarshal(data, &a); err != nil {
		return Account{}, err
	}
	if err := a.Validate(); err != nil {
		return Account{}, err
	}
	return a, nil
}

// EncodeDevice renders the device record as indented JSON.
func EncodeDevice(d Device) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return marshal(d)
}

// DecodeDevice parses and validates a device record.
func DecodeDevice(data []byte) (Device, error) {
	var d Device
	if err := unmarshal(data, &d); err != nil {
		return Device{}, err
	}
	if err := d.Validate(); err != nil {
		return Device{}, err
	}
	return d, nil
}

// EncodeAccountKey renders an ECDSA account key as PKCS#8 PEM.
func EncodeAccountKey(key *ecdsa.PrivateKey) ([]byte, error) {
	if key == nil {
		return nil, fmt.Errorf("%w: nil account key", ErrInvalidRecord)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode account key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: der}), nil
}

// DecodeAccountKey parses a PKCS#8 PEM account key and requires ECDSA.
func DecodeAccountKey(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != pemPrivateKey {
		return nil, fmt.Errorf("%w: account key is not a PRIVATE KEY PEM block", ErrInvalidRecord)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: account key: %w", ErrInvalidRecord, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: account key is %T, want ECDSA", ErrInvalidRecord, parsed)
	}
	return key, nil
}

// EncodeChain renders DER certificates as concatenated PEM, leaf first.
func EncodeChain(ders [][]byte) ([]byte, error) {
	if len(ders) == 0 {
		return nil, fmt.Errorf("%w: empty chain", ErrInvalidRecord)
	}
	var out bytes.Buffer
	for _, der := range ders {
		if err := pem.Encode(&out, &pem.Block{Type: pemCertificate, Bytes: der}); err != nil {
			return nil, fmt.Errorf("encode chain: %w", err)
		}
	}
	return out.Bytes(), nil
}

// DecodeChain parses concatenated CERTIFICATE PEM blocks into DER, in order.
// It does not parse the certificates themselves.
func DecodeChain(data []byte) ([][]byte, error) {
	var ders [][]byte
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != pemCertificate {
			return nil, fmt.Errorf("%w: chain contains a %q block", ErrInvalidRecord, block.Type)
		}
		ders = append(ders, block.Bytes)
	}
	if len(ders) == 0 {
		return nil, fmt.Errorf("%w: chain has no CERTIFICATE block", ErrInvalidRecord)
	}
	return ders, nil
}

func marshal(v any) ([]byte, error) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode record: %w", err)
	}
	return append(out, '\n'), nil
}

// unmarshal decodes exactly one JSON object; trailing data and non-object
// documents are rejected so a truncated or concatenated file never passes.
func unmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRecord, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data after the record", ErrInvalidRecord)
	}
	return nil
}
