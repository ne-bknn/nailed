// Package identity is the single facade over nailed's TPM-backed key: the
// management operations the CLI needs and the hot-path operations the PKCS#11
// bridge needs. Everything below it (TPM access, on-disk storage) is an
// implementation detail. It is safe for concurrent use within a process.
package identity

import (
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"sync"

	"github.com/ne-bknn/nailed/linux/internal/store"
	"github.com/ne-bknn/nailed/linux/internal/tpmkey"
)

var (
	// ErrNoIdentity is returned when no key has been generated yet.
	ErrNoIdentity = errors.New("no identity: generate one first")
	// ErrIdentityExists is returned by Generate without Force when a key exists.
	ErrIdentityExists = errors.New("identity already exists (use Force to overwrite)")
	// ErrLoginRequired is returned when a PIN-protected key is used before Login.
	ErrLoginRequired = errors.New("login required: key is PIN-protected")
	// ErrNoCertificate is returned when no certificate has been imported.
	ErrNoCertificate = errors.New("no certificate imported")
)

// Manager owns one nailed identity.
type Manager struct {
	store *store.Store
	open  tpmkey.Opener

	mu   sync.Mutex // guards auth, the only mutable in-process state
	auth []byte     // cached PIN after a successful Login
}

// Dir returns the on-disk identity directory.
func (m *Manager) Dir() string { return m.store.Dir() }

// Open returns a Manager backed by the real TPM and the store at home (empty
// uses the default location).
func Open(home string) (*Manager, error) {
	return OpenWith(home, tpmkey.Linux(""))
}

// OpenWith returns a Manager using a caller-supplied TPM opener, for tests
// against the simulator.
func OpenWith(home string, open tpmkey.Opener) (*Manager, error) {
	st, err := store.Open(home)
	if err != nil {
		return nil, err
	}
	return &Manager{store: st, open: open}, nil
}

// Generate creates a new TPM key and persists it. If a key already exists it
// fails unless o.Force is set, in which case the old key and any certificate are
// discarded first.
func (m *Manager) Generate(o GenerateOpts) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.store.HasKey() && !o.Force {
		return ErrIdentityExists
	}

	keyPEM, err := tpmkey.Create(m.open, o.PIN)
	if err != nil {
		return err
	}
	if err := m.store.WriteKey(keyPEM); err != nil {
		return err
	}
	// A fresh key invalidates any previous certificate and cached PIN.
	if err := m.store.DeleteCert(); err != nil {
		return err
	}
	m.auth = nil
	return nil
}

// Delete removes the identity and certificate. Without force it errors if no
// identity exists, so accidental no-ops are visible.
func (m *Manager) Delete(force bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.store.HasKey() && !force {
		return ErrNoIdentity
	}
	if err := m.store.DeleteKey(); err != nil {
		return err
	}
	if err := m.store.DeleteCert(); err != nil {
		return err
	}
	m.auth = nil
	return nil
}

// KeyType reports whether the identity is PIN-protected.
func (m *Manager) KeyType() (KeyType, error) {
	keyPEM, err := m.readKey()
	if err != nil {
		return NoAuth, err
	}
	hasAuth, err := tpmkey.HasAuth(keyPEM)
	if err != nil {
		return NoAuth, err
	}
	if hasAuth {
		return PIN, nil
	}
	return NoAuth, nil
}

// Login validates a PIN against the key and caches it for later signing. It
// errors for a no-auth key (nothing to log in to) and on an incorrect PIN. A
// wrong PIN also advances the TPM's dictionary-attack lockout.
func (m *Manager) Login(pin []byte) error {
	keyPEM, err := m.readKey()
	if err != nil {
		return err
	}
	hasAuth, err := tpmkey.HasAuth(keyPEM)
	if err != nil {
		return err
	}
	if !hasAuth {
		return errors.New("key is not PIN-protected; no login required")
	}
	if len(pin) == 0 {
		return errors.New("empty PIN")
	}
	if err := tpmkey.ValidateAuth(m.open, keyPEM, pin); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}

	m.mu.Lock()
	m.auth = append([]byte(nil), pin...)
	m.mu.Unlock()
	return nil
}

// Sign signs a 32-byte SHA-256 digest and returns an ASN.1 DER ECDSA signature.
// PIN-protected keys require a prior successful Login.
func (m *Manager) Sign(digest []byte) ([]byte, error) {
	keyPEM, err := m.readKey()
	if err != nil {
		return nil, err
	}
	hasAuth, err := tpmkey.HasAuth(keyPEM)
	if err != nil {
		return nil, err
	}

	var auth []byte
	if hasAuth {
		m.mu.Lock()
		auth = m.auth
		m.mu.Unlock()
		if auth == nil {
			return nil, ErrLoginRequired
		}
	}
	return tpmkey.Sign(m.open, keyPEM, digest, auth)
}

// PublicKey returns the identity's public key, read from the stored key blob.
func (m *Manager) PublicKey() (*ecdsa.PublicKey, error) {
	keyPEM, err := m.readKey()
	if err != nil {
		return nil, err
	}
	return tpmkey.PublicKey(keyPEM)
}

// Certificate returns the imported leaf certificate in DER form.
func (m *Manager) Certificate() ([]byte, error) {
	if !m.store.HasCert() {
		return nil, ErrNoCertificate
	}
	return m.store.ReadCert()
}

// ImportCertificate validates a DER certificate and stores it. The certificate's
// public key must match the TPM key, so a mismatched or wrong-key certificate is
// rejected.
func (m *Manager) ImportCertificate(der []byte) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parse certificate: %w", err)
	}
	certPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("certificate public key is %T, want ECDSA", cert.PublicKey)
	}

	keyPub, err := m.PublicKey()
	if err != nil {
		return err
	}
	if !certPub.Equal(keyPub) {
		return errors.New("certificate public key does not match TPM key")
	}
	return m.store.WriteCert(der)
}

// CSR builds and signs a PKCS#10 certificate request with the given common name
// and returns it DER-encoded. PIN-protected keys require a prior Login.
func (m *Manager) CSR(commonName string) ([]byte, error) {
	keyPEM, err := m.readKey()
	if err != nil {
		return nil, err
	}
	hasAuth, err := tpmkey.HasAuth(keyPEM)
	if err != nil {
		return nil, err
	}

	var auth []byte
	if hasAuth {
		m.mu.Lock()
		auth = m.auth
		m.mu.Unlock()
		if auth == nil {
			return nil, ErrLoginRequired
		}
	}

	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: commonName},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	return tpmkey.CreateCSR(m.open, keyPEM, auth, tmpl)
}

// Status summarizes the identity. It never fails for a missing identity; the
// zero-ish Status with HasIdentity=false conveys that.
func (m *Manager) Status() (Status, error) {
	var s Status
	if !m.store.HasKey() {
		return s, nil
	}
	s.HasIdentity = true

	kt, err := m.KeyType()
	if err != nil {
		return s, err
	}
	s.KeyType = kt

	if pub, err := m.PublicKey(); err == nil {
		s.PublicKey = pub
	}

	if m.store.HasCert() {
		s.HasCertificate = true
		if der, err := m.store.ReadCert(); err == nil {
			if cert, err := x509.ParseCertificate(der); err == nil {
				s.CertSubject = cert.Subject.String()
			}
		}
	}
	return s, nil
}

// readKey returns the stored key blob or ErrNoIdentity.
func (m *Manager) readKey() ([]byte, error) {
	if !m.store.HasKey() {
		return nil, ErrNoIdentity
	}
	return m.store.ReadKey()
}
