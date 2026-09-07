//go:build windows

// Package identity is the single facade over nailed's TPM-backed identity on
// Windows, mirroring linux/identity: the key lives in the Microsoft Platform
// Crypto Provider (internal/cngstore), the certificate in CurrentUser\My
// linked to that key, and the lifecycle records under %LOCALAPPDATA%\nailed
// (internal/records). Everything below it is an implementation detail.
package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/ne-bknn/nailed/windows/internal/cngstore"
	"github.com/ne-bknn/nailed/windows/internal/records"
)

var (
	// ErrNoIdentity is returned when no key has been generated yet.
	ErrNoIdentity = errors.New("no identity: generate one first")
	// ErrIdentityExists is returned by Generate without force when a key exists.
	ErrIdentityExists = errors.New("identity already exists (use -force to overwrite)")
	// ErrNoCertificate is returned when the store holds no certificate for the key.
	ErrNoCertificate = cngstore.ErrNoCertificate
)

// Manager owns one nailed identity: the key container and its records.
type Manager struct {
	key string
	rec *records.Store
}

// Status summarizes the identity. HasIdentity false means nothing else about
// the key is meaningful; HasCertificate false likewise for the certificate.
type Status struct {
	HasIdentity bool
	// HardwareKnown reports whether NCRYPT_IMPL_TYPE could be read;
	// HardwareBacked is only meaningful when it is true.
	HardwareKnown  bool
	HardwareBacked bool
	PublicKey      *ecdsa.PublicKey

	HasCertificate bool
	CertSubject    string
	CertIssuer     string
	NotBefore      time.Time
	NotAfter       time.Time
	Thumbprint     string
	// CertMatchesKey is false for a certificate that is only linked to the
	// container by CERT_KEY_PROV_INFO (its key was regenerated since).
	CertMatchesKey bool

	HasAccount bool
	Account    records.Account
	HasDevice  bool
	Device     records.Device
}

// Open returns a Manager for the default key container with records at
// home (empty uses the default %LOCALAPPDATA%\nailed).
func Open(home string) (*Manager, error) {
	rec, err := records.Open(home)
	if err != nil {
		return nil, err
	}
	return &Manager{key: cngstore.DefaultKeyName, rec: rec}, nil
}

// Dir returns the records directory.
func (m *Manager) Dir() string { return m.rec.Dir() }

// KeyName returns the Platform Crypto Provider container name.
func (m *Manager) KeyName() string { return m.key }

// Records exposes the lifecycle records store.
func (m *Manager) Records() *records.Store { return m.rec }

// Exists reports whether the key container is present.
func (m *Manager) Exists() (bool, error) { return cngstore.Exists(m.key) }

// Generate creates the TPM key. Without force it fails when a key exists;
// with force the old key's certificate is removed first (it can no longer
// be used) and the container is overwritten. Records are kept: the ACME
// account is independent of the device key.
func (m *Manager) Generate(force bool) error {
	present, err := cngstore.Exists(m.key)
	if err != nil {
		return err
	}
	if present && !force {
		return ErrIdentityExists
	}
	if present {
		if _, err := cngstore.DeleteCertificate(m.key); err != nil {
			return err
		}
	}
	return cngstore.Generate(m.key, force)
}

// Delete removes the certificate, the key and every record. Without force
// it errors when no identity exists, so accidental no-ops are visible.
func (m *Manager) Delete(force bool) error {
	present, err := cngstore.Exists(m.key)
	if err != nil {
		return err
	}
	if !present && !force {
		return ErrNoIdentity
	}
	// Certificates first: matching by public key needs the key to exist.
	if _, err := cngstore.DeleteCertificate(m.key); err != nil {
		return err
	}
	if present {
		if err := cngstore.Delete(m.key); err != nil {
			return err
		}
	}
	return m.rec.Clear()
}

// PublicKey returns the key container's public key.
func (m *Manager) PublicKey() (*ecdsa.PublicKey, error) {
	if err := m.requireKey(); err != nil {
		return nil, err
	}
	return cngstore.PublicKey(m.key)
}

// Signer returns a crypto.Signer backed by the TPM key (DER ECDSA output).
func (m *Manager) Signer() (crypto.Signer, error) {
	if err := m.requireKey(); err != nil {
		return nil, err
	}
	return cngstore.NewSigner(m.key)
}

// CSR builds and signs a PKCS#10 request with the given common name and a
// requested Client Authentication EKU, DER-encoded.
func (m *Manager) CSR(commonName string) ([]byte, error) {
	signer, err := m.Signer()
	if err != nil {
		return nil, err
	}
	// id-ce-extKeyUsage carrying id-kp-clientAuth (RFC 5280 §4.2.1.12): the
	// EKU every consumer here (Schannel, OpenVPN, EAP-TLS) checks for.
	oidExtKeyUsage := asn1.ObjectIdentifier{2, 5, 29, 37}
	oidClientAuth := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{oidClientAuth})
	if err != nil {
		return nil, fmt.Errorf("encode EKU: %w", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: commonName},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ExtraExtensions:    []pkix.Extension{{Id: oidExtKeyUsage, Value: eku}},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, signer)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}
	return der, nil
}

// ImportCertificate validates a DER certificate against the TPM key and
// installs it in CurrentUser\My, linked to the key container.
func (m *Manager) ImportCertificate(der []byte) error {
	if err := m.requireKey(); err != nil {
		return err
	}
	return cngstore.ImportCertificate(der, m.key)
}

// Certificate returns the identity's certificate in DER form.
func (m *Manager) Certificate() ([]byte, error) {
	der, _, err := cngstore.FindCertificate(m.key)
	return der, err
}

// Thumbprint returns the certificate's SHA-1 thumbprint as uppercase hex.
func (m *Manager) Thumbprint() (string, error) {
	_, sum, err := cngstore.FindCertificate(m.key)
	if err != nil {
		return "", err
	}
	return cngstore.FormatThumbprint(sum), nil
}

// DeleteCertificate removes the identity's certificates from the store and
// reports how many were removed.
func (m *Manager) DeleteCertificate() (int, error) { return cngstore.DeleteCertificate(m.key) }

// Status summarizes the identity. It never fails for a missing identity,
// certificate or record; only a failing provider does.
func (m *Manager) Status() (Status, error) {
	var s Status
	present, err := cngstore.Exists(m.key)
	if err != nil {
		return s, err
	}
	s.HasIdentity = present
	if present {
		m.fillKey(&s)
	}
	if err := m.fillCertificate(&s); err != nil {
		return s, err
	}
	m.fillRecords(&s)
	return s, nil
}

func (m *Manager) fillKey(s *Status) {
	if hw, err := cngstore.HardwareBacked(m.key); err == nil {
		s.HardwareKnown, s.HardwareBacked = true, hw
	}
	if pub, err := cngstore.PublicKey(m.key); err == nil {
		s.PublicKey = pub
	}
}

func (m *Manager) fillCertificate(s *Status) error {
	der, sum, err := cngstore.FindCertificate(m.key)
	if errors.Is(err, cngstore.ErrNoCertificate) {
		return nil
	}
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("stored certificate does not parse: %w", err)
	}
	s.HasCertificate = true
	s.CertSubject = cert.Subject.String()
	s.CertIssuer = cert.Issuer.String()
	s.NotBefore, s.NotAfter = cert.NotBefore, cert.NotAfter
	s.Thumbprint = cngstore.FormatThumbprint(sum)
	if s.PublicKey != nil {
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		s.CertMatchesKey = ok && pub.Equal(s.PublicKey)
	}
	return nil
}

func (m *Manager) fillRecords(s *Status) {
	if acc, err := m.rec.ReadAccount(); err == nil {
		s.HasAccount, s.Account = true, acc
	}
	if dev, err := m.rec.ReadDevice(); err == nil {
		s.HasDevice, s.Device = true, dev
	}
}

// requireKey maps a missing container to ErrNoIdentity.
func (m *Manager) requireKey() error {
	present, err := cngstore.Exists(m.key)
	if err != nil {
		return err
	}
	if !present {
		return ErrNoIdentity
	}
	return nil
}
