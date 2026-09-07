// Package tpmkey wraps the low-level TPM operations nailed needs: creating a
// P-256 signing key under a deterministically-derived SRK, signing externally
// supplied digests, and recovering the public key from a stored key blob.
//
// All TPM access goes through an [Opener], which yields a fresh connection per
// call. We never hold a long-lived handle: every operation opens the device,
// does its work, and closes. Cross-process and cross-goroutine arbitration of
// the single TPM is the kernel resource manager's job (that is why we target
// /dev/tpmrm0, not the raw /dev/tpm0), so there is deliberately no lock here.
package tpmkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"fmt"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// DefaultDevice is the in-kernel TPM resource manager device.
const DefaultDevice = "/dev/tpmrm0"

// digestLen is the SHA-256 digest size; the only digest length we accept.
const digestLen = 32

// Opener returns a fresh TPM connection. Production uses [Linux]; tests inject
// an opener backed by the software simulator.
type Opener func() (transport.TPMCloser, error)

// Linux returns an Opener for a physical TPM device file. An empty path selects
// [DefaultDevice].
func Linux(path string) Opener {
	if path == "" {
		path = DefaultDevice
	}
	return func() (transport.TPMCloser, error) {
		t, err := linuxtpm.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open tpm %q: %w", path, err)
		}
		return t, nil
	}
}

// Create generates a new NIST P-256 ECDSA signing key under the SRK and returns
// it serialized as a TSS2 PEM blob (the wrapped private area never leaves the
// TPM in the clear). If pin is non-empty it becomes the key's authValue, so
// every later use requires it.
func Create(open Opener, pin []byte) ([]byte, error) {
	t, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = t.Close() }()

	var opts []keyfile.TPMKeyOption
	if len(pin) > 0 {
		opts = append(opts, keyfile.WithUserAuth(pin))
	}

	key, err := keyfile.NewLoadableKey(t, tpm2.TPMAlgECC, 256, nil /* ownerAuth */, opts...)
	if err != nil {
		return nil, fmt.Errorf("create tpm key: %w", err)
	}

	var buf bytes.Buffer
	if err := keyfile.Encode(&buf, key); err != nil {
		return nil, fmt.Errorf("encode tpm key: %w", err)
	}
	return buf.Bytes(), nil
}

// Sign signs a 32-byte SHA-256 digest with the key in keyPEM and returns the
// signature ASN.1 DER-encoded (ECDSA-Sig-Value), which is what the PKCS#11
// module expects. Auth is the key's PIN, or nil for a no-auth key.
//
// SignASN1 derives the SRK, loads the leaf, applies auth, signs, and flushes
// every transient handle internally, so this function holds no TPM state.
func Sign(open Opener, keyPEM, digest, auth []byte) ([]byte, error) {
	if len(digest) != digestLen {
		return nil, fmt.Errorf("digest must be %d bytes, got %d", digestLen, len(digest))
	}
	key, err := keyfile.Decode(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("decode tpm key: %w", err)
	}

	t, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = t.Close() }()

	sess := keyfile.NewTPMSession(t)
	// The final argument is the key algorithm (TPMAlgECC), not the signature
	// scheme; SignASN1 selects ECDSA for ECC keys internally.
	sig, err := keyfile.SignASN1(sess, key, nil /* ownerAuth */, auth, digest, tpm2.TPMAlgSHA256, tpm2.TPMAlgECC)
	if err != nil {
		return nil, fmt.Errorf("tpm sign: %w", err)
	}
	return sig, nil
}

// ValidateAuth confirms auth is the correct PIN for the key by attempting a
// throwaway signature. A wrong PIN both fails here and advances the TPM's
// dictionary-attack lockout, which is the point: brute force is rate-limited by
// hardware. Returns nil if auth is accepted.
func ValidateAuth(open Opener, keyPEM, auth []byte) error {
	var probe [digestLen]byte
	_, err := Sign(open, keyPEM, probe[:], auth)
	return err
}

// PublicKey extracts the *ecdsa.PublicKey from a stored key blob. The public
// area is carried inside the blob, so this needs no TPM access.
func PublicKey(keyPEM []byte) (*ecdsa.PublicKey, error) {
	key, err := keyfile.Decode(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("decode tpm key: %w", err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("extract public key: %w", err)
	}
	ecpub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unexpected public key type %T", pub)
	}
	return ecpub, nil
}

// CreateCSR builds and signs a PKCS#10 certificate request for the key in
// keyPEM, returning it DER-encoded. Auth is the PIN, or nil for a no-auth key.
// The signature is produced by the TPM via a crypto.Signer that uses the
// open connection for the single Sign call made by CreateCertificateRequest.
func CreateCSR(open Opener, keyPEM, auth []byte, tmpl *x509.CertificateRequest) ([]byte, error) {
	key, err := keyfile.Decode(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("decode tpm key: %w", err)
	}

	t, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = t.Close() }()

	signer := keyfile.NewTPMKeySigner(
		key,
		func() ([]byte, error) { return nil, nil },                 // owner auth
		func() transport.TPMCloser { return t },                    // TPM connection
		func(*keyfile.TPMKey) ([]byte, error) { return auth, nil }, // key auth
	)

	csr, err := x509.CreateCertificateRequest(rand.Reader, tmpl, signer)
	if err != nil {
		return nil, fmt.Errorf("create csr: %w", err)
	}
	return csr, nil
}

// HasAuth reports whether the key in keyPEM is PIN-protected.
func HasAuth(keyPEM []byte) (bool, error) {
	key, err := keyfile.Decode(keyPEM)
	if err != nil {
		return false, fmt.Errorf("decode tpm key: %w", err)
	}
	return key.HasAuth(), nil
}
