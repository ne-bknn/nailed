// Package store persists nailed's on-disk identity: the wrapped TPM key blob
// (TSS2 PEM), the leaf certificate and chain (PEM), the attestation key blob,
// the device registration, and the ACME account (PKCS#8 key + JSON record).
// The directory self-initializes on first write, so there is no separate
// setup step. Every write is atomic (temp file + rename).
//
// Record lifetimes (linux/README.md, "Store layout"): a new identity
// (ReplaceKey) discards the certificate, the chain, the AK and the device
// registration — the RA identifies a device by its AK, and a fresh identity
// is a fresh device — but keeps the ACME account, which belongs to the user,
// not to the device. DeleteAll wipes everything.
package store

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	keyFile        = "key.tss2.pem"
	certFile       = "cert.pem"
	chainFile      = "chain.pem"
	akFile         = "ak.tss2.pem"
	deviceFile     = "device.json"
	accountKeyFile = "acme-account.key"
	accountFile    = "acme-account.json"

	dirPerm  = 0o700
	filePerm = 0o600

	pemCertificate = "CERTIFICATE"
	pemPrivateKey  = "PRIVATE KEY"
)

// Files lists every record file name the store may hold.
func Files() []string {
	return []string{keyFile, certFile, chainFile, akFile, deviceFile, accountKeyFile, accountFile}
}

// Device is the persisted TPM device registration (docs/ATTESTATION.md §3).
type Device struct {
	// HardwareModule is the registered order identifier value
	// ("<serial>/1.3.6.1.4.1.64266.2.1").
	HardwareModule string `json:"hardware_module"`
	DeviceID       string `json:"device_id"`
	// RAURL is the RA the device is registered with.
	RAURL        string    `json:"ra_url"`
	RegisteredAt time.Time `json:"registered_at"`
}

// Account is the persisted ACME account (docs/ATTESTATION.md §5); its key
// lives next to it in acme-account.key.
type Account struct {
	// URL is the account URL (the JWS kid).
	URL       string    `json:"url"`
	Directory string    `json:"directory"`
	Tier      string    `json:"tier"`
	CreatedAt time.Time `json:"created_at"`
}

// Store is a handle to a nailed identity directory.
type Store struct {
	dir string
}

// DefaultHome resolves the identity directory: $NAILED_HOME if set, else
// $XDG_CONFIG_HOME/nailed, else ~/.config/nailed.
func DefaultHome() (string, error) {
	if h := os.Getenv("NAILED_HOME"); h != "" {
		return h, nil
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "nailed"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "nailed"), nil
}

// Open returns a Store rooted at dir, creating it if needed. An empty dir uses
// [DefaultHome].
func Open(dir string) (*Store, error) {
	if dir == "" {
		var err error
		if dir, err = DefaultHome(); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("create store dir %q: %w", dir, err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the identity directory path.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

// HasKey reports whether a key blob is present.
func (s *Store) HasKey() bool { return exists(s.path(keyFile)) }

// ReadKey returns the raw TSS2 PEM key blob.
func (s *Store) ReadKey() ([]byte, error) { return os.ReadFile(s.path(keyFile)) }

// WriteKey atomically stores the TSS2 PEM key blob.
func (s *Store) WriteKey(pemBytes []byte) error { return writeAtomic(s.path(keyFile), pemBytes) }

// DeleteKey removes the key blob. Missing is not an error.
func (s *Store) DeleteKey() error { return removeIfExists(s.path(keyFile)) }

// ReplaceKey installs a new identity key and discards everything a fresh
// identity invalidates: certificate, chain, AK and device registration. The
// ACME account survives (see the package comment).
func (s *Store) ReplaceKey(pemBytes []byte) error {
	if err := s.WriteKey(pemBytes); err != nil {
		return err
	}
	return errors.Join(s.DeleteCert(), s.DeleteChain(), s.DeleteAK(), s.DeleteDevice())
}

// DeleteAll removes every record: key, certificate, chain, AK, device and
// account. Missing records are not errors.
func (s *Store) DeleteAll() error {
	return errors.Join(
		s.DeleteKey(), s.DeleteCert(), s.DeleteChain(), s.DeleteAK(), s.DeleteDevice(), s.DeleteAccount(),
	)
}

// HasCert reports whether a certificate is present.
func (s *Store) HasCert() bool { return exists(s.path(certFile)) }

// ReadCert returns the certificate in DER form.
func (s *Store) ReadCert() ([]byte, error) {
	raw, err := os.ReadFile(s.path(certFile))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != pemCertificate {
		return nil, fmt.Errorf("store: %s is not a PEM certificate", certFile)
	}
	return block.Bytes, nil
}

// WriteCert stores a DER certificate, wrapping it in PEM.
func (s *Store) WriteCert(der []byte) error {
	return writeAtomic(s.path(certFile), pemCerts([][]byte{der}))
}

// DeleteCert removes the certificate. Missing is not an error.
func (s *Store) DeleteCert() error { return removeIfExists(s.path(certFile)) }

// HasChain reports whether an issued chain is present.
func (s *Store) HasChain() bool { return exists(s.path(chainFile)) }

// ReadChain returns the issued chain as DER certificates, leaf first.
func (s *Store) ReadChain() ([][]byte, error) {
	raw, err := os.ReadFile(s.path(chainFile))
	if err != nil {
		return nil, err
	}
	var ders [][]byte
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != pemCertificate {
			return nil, fmt.Errorf("store: %s holds a %s block", chainFile, block.Type)
		}
		ders = append(ders, block.Bytes)
	}
	if len(ders) == 0 {
		return nil, fmt.Errorf("store: %s holds no certificate", chainFile)
	}
	return ders, nil
}

// WriteChain stores the issued chain (leaf first) as PEM.
func (s *Store) WriteChain(ders [][]byte) error {
	if len(ders) == 0 {
		return errors.New("store: empty chain")
	}
	return writeAtomic(s.path(chainFile), pemCerts(ders))
}

// DeleteChain removes the chain. Missing is not an error.
func (s *Store) DeleteChain() error { return removeIfExists(s.path(chainFile)) }

// HasAK reports whether an attestation key blob is present.
func (s *Store) HasAK() bool { return exists(s.path(akFile)) }

// ReadAK returns the raw TSS2 PEM AK blob.
func (s *Store) ReadAK() ([]byte, error) { return os.ReadFile(s.path(akFile)) }

// WriteAK atomically stores the TSS2 PEM AK blob.
func (s *Store) WriteAK(pemBytes []byte) error { return writeAtomic(s.path(akFile), pemBytes) }

// DeleteAK removes the AK blob. Missing is not an error.
func (s *Store) DeleteAK() error { return removeIfExists(s.path(akFile)) }

// HasDevice reports whether a device registration is present.
func (s *Store) HasDevice() bool { return exists(s.path(deviceFile)) }

// ReadDevice returns the device registration.
func (s *Store) ReadDevice() (Device, error) {
	var d Device
	if err := s.readJSON(deviceFile, &d); err != nil {
		return Device{}, err
	}
	return d, nil
}

// WriteDevice stores the device registration.
func (s *Store) WriteDevice(d Device) error { return s.writeJSON(deviceFile, d) }

// DeleteDevice removes the device registration. Missing is not an error.
func (s *Store) DeleteDevice() error { return removeIfExists(s.path(deviceFile)) }

// HasAccount reports whether both the account record and its key are present.
func (s *Store) HasAccount() bool {
	return exists(s.path(accountFile)) && exists(s.path(accountKeyFile))
}

// ReadAccount returns the account record and its signing key.
func (s *Store) ReadAccount() (Account, crypto.Signer, error) {
	var a Account
	if err := s.readJSON(accountFile, &a); err != nil {
		return Account{}, nil, err
	}
	raw, err := os.ReadFile(s.path(accountKeyFile))
	if err != nil {
		return Account{}, nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != pemPrivateKey {
		return Account{}, nil, fmt.Errorf("store: %s is not a PKCS#8 PEM key", accountKeyFile)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Account{}, nil, fmt.Errorf("store: %s: %w", accountKeyFile, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return Account{}, nil, fmt.Errorf("store: %s holds a %T, not a signer", accountKeyFile, key)
	}
	return a, signer, nil
}

// WriteAccount stores the account key (PKCS#8 PEM, 0600) and then the
// record, so a record never exists without its key.
func (s *Store) WriteAccount(a Account, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("store: encode account key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: der})
	if err := writeAtomic(s.path(accountKeyFile), pemBytes); err != nil {
		return err
	}
	return s.writeJSON(accountFile, a)
}

// DeleteAccount removes the account record and key. Missing is not an error.
func (s *Store) DeleteAccount() error {
	return errors.Join(removeIfExists(s.path(accountFile)), removeIfExists(s.path(accountKeyFile)))
}

func pemCerts(ders [][]byte) []byte {
	var buf bytes.Buffer
	for _, der := range ders {
		_ = pem.Encode(&buf, &pem.Block{Type: pemCertificate, Bytes: der}) // bytes.Buffer never fails
	}
	return buf.Bytes()
}

func (s *Store) readJSON(name string, v any) error {
	raw, err := os.ReadFile(s.path(name))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("store: %s: %w", name, err)
	}
	return nil
}

func (s *Store) writeJSON(name string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("store: encode %s: %w", name, err)
	}
	return writeAtomic(s.path(name), append(raw, '\n'))
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// writeAtomic writes data to a temp file in the same directory and renames it
// into place, so a reader never sees a partial file.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after successful rename

	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename into place: %w", err)
	}
	return nil
}
