// Package identity is the single facade over nailed's TPM-backed key: the
// management operations the CLI needs and the hot-path operations the PKCS#11
// bridge needs. Everything below it (TPM access, on-disk storage) is an
// implementation detail. It is safe for concurrent use within a process.
//
// Besides the leaf key it owns the attestation key (AK), the device
// registration and the ACME account that Phases 2 and 3 add
// (docs/ATTESTATION.md §3, §5); Attest makes a Manager an enroll.Attester.
package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"sync"

	"github.com/ne-bknn/nailed/enroll/attobj"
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
	// ErrNoAK is returned when an attestation key is needed but none is stored.
	ErrNoAK = errors.New("no attestation key: run enroll first")
	// ErrNoDevice is returned when the device is not registered with an RA.
	ErrNoDevice = errors.New("device not registered: run enroll first")
	// ErrNoAccount is returned when no ACME account is persisted.
	ErrNoAccount = errors.New("no acme account: run enroll first")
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
// fails unless o.Force is set. A new identity is a new device: the old
// certificate, chain, AK and device registration are discarded; the ACME
// account (the user's, not the device's) is kept so re-enrollment needs no
// SSO (store package doc).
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
	if err := m.store.ReplaceKey(keyPEM); err != nil {
		return err
	}
	m.auth = nil
	return nil
}

// Delete removes the identity and every record around it: certificate,
// chain, AK, device registration and ACME account. Without force it errors
// if no identity exists, so accidental no-ops are visible.
func (m *Manager) Delete(force bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.store.HasKey() && !force {
		return ErrNoIdentity
	}
	if err := m.store.DeleteAll(); err != nil {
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
	keyPEM, auth, err := m.keyAndAuth()
	if err != nil {
		return nil, err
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

// ImportChain imports an issued chain (leaf first): the leaf as the
// certificate (with the key check of ImportCertificate) and the whole chain
// alongside it.
func (m *Manager) ImportChain(ders [][]byte) error {
	if len(ders) == 0 {
		return errors.New("empty chain")
	}
	if err := m.ImportCertificate(ders[0]); err != nil {
		return err
	}
	return m.store.WriteChain(ders)
}

// Chain returns the issued chain (leaf first) when one was stored.
func (m *Manager) Chain() ([][]byte, error) {
	if !m.store.HasChain() {
		return nil, ErrNoCertificate
	}
	return m.store.ReadChain()
}

// DeleteCertificate removes the certificate and chain (after a revocation).
func (m *Manager) DeleteCertificate() error {
	return errors.Join(m.store.DeleteCert(), m.store.DeleteChain())
}

// CSR builds and signs a PKCS#10 certificate request with the given common name
// and returns it DER-encoded. PIN-protected keys require a prior Login.
func (m *Manager) CSR(commonName string) ([]byte, error) {
	keyPEM, auth, err := m.keyAndAuth()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: commonName},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	return tpmkey.CreateCSR(m.open, keyPEM, auth, tmpl)
}

// EnsureAK creates and stores the attestation key if none exists. The AK
// outlives certificates (it is the device's identity at the RA) but not the
// leaf identity (Generate).
func (m *Manager) EnsureAK() error {
	if m.store.HasAK() {
		return nil
	}
	akPEM, err := tpmkey.CreateAK(m.open)
	if err != nil {
		return fmt.Errorf("create attestation key: %w", err)
	}
	return m.store.WriteAK(akPEM)
}

// HasAK reports whether an attestation key is stored.
func (m *Manager) HasAK() bool { return m.store.HasAK() }

// AKPublicArea returns the AK's TPMT_PUBLIC (the registration ak_pub).
func (m *Manager) AKPublicArea() ([]byte, error) {
	akPEM, err := m.readAK()
	if err != nil {
		return nil, err
	}
	return tpmkey.AKPublicArea(akPEM)
}

// HardwareModule is the order identifier derived from the AK
// (docs/ATTESTATION.md §2).
func (m *Manager) HardwareModule() (attobj.HardwareModule, error) {
	area, err := m.AKPublicArea()
	if err != nil {
		return attobj.HardwareModule{}, err
	}
	return attobj.TPMIdentifier(area), nil
}

// EKCertificate reads the EK certificate from the TPM and returns it with
// the EK public key and the template kind it matches.
func (m *Manager) EKCertificate() ([]byte, crypto.PublicKey, tpmkey.EKKind, error) {
	return tpmkey.EKCertificate(m.open)
}

// ActivateCredential answers the RA's credential-activation challenge for
// the stored AK (docs/ATTESTATION.md §3).
func (m *Manager) ActivateCredential(kind tpmkey.EKKind, credentialBlob, encryptedSecret []byte) ([]byte, error) {
	akPEM, err := m.readAK()
	if err != nil {
		return nil, err
	}
	return tpmkey.ActivateCredential(m.open, akPEM, kind, credentialBlob, encryptedSecret)
}

// Attest implements enroll.Attester: TPM2_Certify of the leaf under the AK
// with SHA-256(keyAuthorization) as qualifyingData, packed as a WebAuthn tpm
// statement without x5c (docs/ATTESTATION.md §1.1). PIN-protected keys
// require a prior Login.
func (m *Manager) Attest(_ context.Context, keyAuthorization string) (attobj.ChallengeResponse, error) {
	keyPEM, auth, err := m.keyAndAuth()
	if err != nil {
		return attobj.ChallengeResponse{}, err
	}
	akPEM, err := m.readAK()
	if err != nil {
		return attobj.ChallengeResponse{}, err
	}
	res, err := tpmkey.Certify(m.open, keyPEM, auth, akPEM, attobj.KeyAuthorizationHash(keyAuthorization))
	if err != nil {
		return attobj.ChallengeResponse{}, fmt.Errorf("attest: %w", err)
	}
	obj, err := attobj.EncodeTPM(&attobj.TPMStatement{
		Version:  attobj.TPMVersion,
		Alg:      attobj.AlgES256,
		Sig:      res.Sig,
		CertInfo: res.CertInfo,
		PubArea:  res.PubArea,
	})
	if err != nil {
		return attobj.ChallengeResponse{}, fmt.Errorf("attest: %w", err)
	}
	return attobj.NewChallengeResponse(obj, nil, nil), nil
}

// HasDevice reports whether the device is registered with an RA.
func (m *Manager) HasDevice() bool { return m.store.HasDevice() }

// Device returns the device registration.
func (m *Manager) Device() (Device, error) {
	if !m.store.HasDevice() {
		return Device{}, ErrNoDevice
	}
	return m.store.ReadDevice()
}

// SaveDevice persists a device registration.
func (m *Manager) SaveDevice(d Device) error { return m.store.WriteDevice(d) }

// DeleteDevice forgets the device registration.
func (m *Manager) DeleteDevice() error { return m.store.DeleteDevice() }

// HasAccount reports whether an ACME account is persisted.
func (m *Manager) HasAccount() bool { return m.store.HasAccount() }

// Account returns the persisted ACME account and its key.
func (m *Manager) Account() (Account, crypto.Signer, error) {
	if !m.store.HasAccount() {
		return Account{}, nil, ErrNoAccount
	}
	return m.store.ReadAccount()
}

// SaveAccount persists an ACME account and its key.
func (m *Manager) SaveAccount(a Account, key crypto.Signer) error {
	return m.store.WriteAccount(a, key)
}

// DeleteAccount forgets the ACME account.
func (m *Manager) DeleteAccount() error { return m.store.DeleteAccount() }

// Status summarizes the identity and its records. It never fails for a
// missing identity; HasIdentity=false conveys that.
func (m *Manager) Status() (Status, error) {
	var s Status
	m.statusRecords(&s)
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
				s.CertNotBefore, s.CertNotAfter = cert.NotBefore, cert.NotAfter
			}
		}
	}
	s.HasChain = m.store.HasChain()
	return s, nil
}

// statusRecords fills the AK, device and account parts, which exist
// independently of the leaf key.
func (m *Manager) statusRecords(s *Status) {
	if m.store.HasAK() {
		s.HasAK = true
		if hm, err := m.HardwareModule(); err == nil {
			s.HardwareModule = hm.String()
		}
	}
	if d, err := m.Device(); err == nil {
		s.HasDevice, s.Device = true, d
	}
	if a, _, err := m.Account(); err == nil {
		s.HasAccount, s.Account = true, a
	}
}

// readKey returns the stored key blob or ErrNoIdentity.
func (m *Manager) readKey() ([]byte, error) {
	if !m.store.HasKey() {
		return nil, ErrNoIdentity
	}
	return m.store.ReadKey()
}

// readAK returns the stored AK blob or ErrNoAK.
func (m *Manager) readAK() ([]byte, error) {
	if !m.store.HasAK() {
		return nil, ErrNoAK
	}
	return m.store.ReadAK()
}

// keyAndAuth returns the key blob and the auth to use it: nil for a no-auth
// key, the cached PIN after Login, ErrLoginRequired otherwise.
func (m *Manager) keyAndAuth() ([]byte, []byte, error) {
	keyPEM, err := m.readKey()
	if err != nil {
		return nil, nil, err
	}
	hasAuth, err := tpmkey.HasAuth(keyPEM)
	if err != nil {
		return nil, nil, err
	}
	if !hasAuth {
		return keyPEM, nil, nil
	}
	m.mu.Lock()
	auth := m.auth
	m.mu.Unlock()
	if auth == nil {
		return nil, nil, ErrLoginRequired
	}
	return keyPEM, auth, nil
}
