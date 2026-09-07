package records

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	dirPerm  = 0o700
	filePerm = 0o600
)

// Store is a handle to a records directory. Every write is atomic (temp file
// in the same directory, then rename), so a reader never sees a partial
// record; the directory self-initializes on Open.
type Store struct {
	dir string
}

// Open returns a Store rooted at dir, creating it if needed. An empty dir
// uses DefaultDir.
func Open(dir string) (*Store, error) {
	if dir == "" {
		var err error
		if dir, err = DefaultDir(); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("create records dir %q: %w", dir, err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the records directory path.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

// HasAccount reports whether an account record exists.
func (s *Store) HasAccount() bool { return exists(s.path(AccountFile)) }

// ReadAccount loads acme-account.json.
func (s *Store) ReadAccount() (Account, error) {
	raw, err := s.read(AccountFile)
	if err != nil {
		return Account{}, err
	}
	return DecodeAccount(raw)
}

// WriteAccount stores acme-account.json.
func (s *Store) WriteAccount(a Account) error {
	data, err := EncodeAccount(a)
	if err != nil {
		return err
	}
	return writeAtomic(s.path(AccountFile), data)
}

// HasAccountKey reports whether an account key exists.
func (s *Store) HasAccountKey() bool { return exists(s.path(AccountKeyFile)) }

// ReadAccountKey loads acme-account.key.
func (s *Store) ReadAccountKey() (*ecdsa.PrivateKey, error) {
	raw, err := s.read(AccountKeyFile)
	if err != nil {
		return nil, err
	}
	return DecodeAccountKey(raw)
}

// WriteAccountKey stores acme-account.key.
func (s *Store) WriteAccountKey(key *ecdsa.PrivateKey) error {
	data, err := EncodeAccountKey(key)
	if err != nil {
		return err
	}
	return writeAtomic(s.path(AccountKeyFile), data)
}

// HasDevice reports whether a device record exists.
func (s *Store) HasDevice() bool { return exists(s.path(DeviceFile)) }

// ReadDevice loads device.json.
func (s *Store) ReadDevice() (Device, error) {
	raw, err := s.read(DeviceFile)
	if err != nil {
		return Device{}, err
	}
	return DecodeDevice(raw)
}

// WriteDevice stores device.json.
func (s *Store) WriteDevice(d Device) error {
	data, err := EncodeDevice(d)
	if err != nil {
		return err
	}
	return writeAtomic(s.path(DeviceFile), data)
}

// HasChain reports whether a chain file exists.
func (s *Store) HasChain() bool { return exists(s.path(ChainFile)) }

// ReadChain loads chain.pem as DER certificates, leaf first.
func (s *Store) ReadChain() ([][]byte, error) {
	raw, err := s.read(ChainFile)
	if err != nil {
		return nil, err
	}
	return DecodeChain(raw)
}

// WriteChain stores chain.pem.
func (s *Store) WriteChain(ders [][]byte) error {
	data, err := EncodeChain(ders)
	if err != nil {
		return err
	}
	return writeAtomic(s.path(ChainFile), data)
}

// Clear removes every record file. Missing files are not an error; the
// directory itself is kept.
func (s *Store) Clear() error {
	for _, name := range []string{AccountKeyFile, AccountFile, DeviceFile, ChainFile} {
		if err := removeIfExists(s.path(name)); err != nil {
			return err
		}
	}
	return nil
}

// read returns the file's bytes, mapping a missing file to ErrNotFound.
func (s *Store) read(name string) ([]byte, error) {
	raw, err := os.ReadFile(s.path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return raw, nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", filepath.Base(path), err)
	}
	return nil
}

// writeAtomic writes data to a temp file in the same directory and renames
// it into place (os.Rename replaces on Windows too).
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename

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
