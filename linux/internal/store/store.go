// Package store persists nailed's on-disk identity: the wrapped TPM key blob
// (TSS2 PEM) and the leaf certificate (PEM). The directory self-initializes on
// first write, so there is no separate setup step.
package store

import (
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

const (
	keyFile  = "key.tss2.pem"
	certFile = "cert.pem"

	dirPerm  = 0o700
	filePerm = 0o600
)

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

func (s *Store) keyPath() string  { return filepath.Join(s.dir, keyFile) }
func (s *Store) certPath() string { return filepath.Join(s.dir, certFile) }

// HasKey reports whether a key blob is present.
func (s *Store) HasKey() bool { return exists(s.keyPath()) }

// ReadKey returns the raw TSS2 PEM key blob.
func (s *Store) ReadKey() ([]byte, error) { return os.ReadFile(s.keyPath()) }

// WriteKey atomically stores the TSS2 PEM key blob.
func (s *Store) WriteKey(pemBytes []byte) error {
	return writeAtomic(s.keyPath(), pemBytes)
}

// DeleteKey removes the key blob. Missing is not an error.
func (s *Store) DeleteKey() error { return removeIfExists(s.keyPath()) }

// HasCert reports whether a certificate is present.
func (s *Store) HasCert() bool { return exists(s.certPath()) }

// ReadCert returns the certificate in DER form.
func (s *Store) ReadCert() ([]byte, error) {
	raw, err := os.ReadFile(s.certPath())
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("store: %s is not a PEM certificate", certFile)
	}
	return block.Bytes, nil
}

// WriteCert stores a DER certificate, wrapping it in PEM.
func (s *Store) WriteCert(der []byte) error {
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return writeAtomic(s.certPath(), pemBytes)
}

// DeleteCert removes the certificate. Missing is not an error.
func (s *Store) DeleteCert() error { return removeIfExists(s.certPath()) }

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
