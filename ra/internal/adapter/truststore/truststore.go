// Package truststore implements port.AttestTrustStore (PLAN.md §4): the TPM
// vendor EK roots and optional AK roots from files, and the Apple App
// Attestation Root CA embedded in the binary (docs/ATTESTATION.md §6).
package truststore

import (
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// appleRootPEM is https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
// (CN=Apple App Attestation Root CA, valid to 2045-03-15, SHA-256 fingerprint
// 1c:b9:82:3b:a2:8b:a6:ad:2d:33:a0:06:94:1d:e2:ae:4f:51:3e:f1:d4:e8:31:b9:f7:e0:fa:7b:62:42:c9:32).
//
//go:embed apple_app_attest_root_ca.pem
var appleRootPEM []byte

// appleRootCN is what the embedded (or overriding) Apple root must be named.
const appleRootCN = "Apple App Attestation Root CA"

// Config names the root sources. Empty TPMRoots/AKRoots yield empty pools;
// empty AppleRoot selects the embedded certificate.
type Config struct {
	// TPMRoots is a PEM bundle file or a directory of PEM files
	// (RA_ATTEST_TPM_ROOTS).
	TPMRoots string
	// AKRoots is a PEM bundle file or directory (RA_ATTEST_AK_ROOTS).
	AKRoots string
	// AppleRoot overrides the embedded Apple root with a PEM file
	// (RA_ATTEST_APPLE_ROOT); tests inject a synthetic root this way.
	AppleRoot string
}

// Store is an immutable set of pools; safe for concurrent use.
type Store struct {
	tpm, ak, apple *x509.CertPool
}

// Load reads every source. Any unreadable or unparsable input is an error —
// a misconfigured trust store must stop startup, not silently reject.
func Load(cfg Config) (*Store, error) {
	tpm, err := loadPath(cfg.TPMRoots)
	if err != nil {
		return nil, fmt.Errorf("truststore: tpm roots: %w", err)
	}
	ak, err := loadPath(cfg.AKRoots)
	if err != nil {
		return nil, fmt.Errorf("truststore: ak roots: %w", err)
	}
	applePEM := appleRootPEM
	if cfg.AppleRoot != "" {
		if applePEM, err = os.ReadFile(cfg.AppleRoot); err != nil {
			return nil, fmt.Errorf("truststore: apple root: %w", err)
		}
	}
	apple, err := loadApple(applePEM)
	if err != nil {
		return nil, fmt.Errorf("truststore: apple root: %w", err)
	}
	return &Store{tpm: tpm, ak: ak, apple: apple}, nil
}

// TPMRoots implements port.AttestTrustStore.
func (s *Store) TPMRoots() *x509.CertPool { return s.tpm.Clone() }

// AKRoots implements port.AttestTrustStore.
func (s *Store) AKRoots() *x509.CertPool { return s.ak.Clone() }

// AppleRoot implements port.AttestTrustStore.
func (s *Store) AppleRoot() *x509.CertPool { return s.apple.Clone() }

// loadPath builds a pool from a PEM bundle file or every regular file in a
// directory (non-recursive). An empty path is an empty pool; a path that
// yields no certificate is an error.
func loadPath(path string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if path == "" {
		return pool, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	files := []string{path}
	if info.IsDir() {
		if files, err = dirFiles(path); err != nil {
			return nil, err
		}
	}
	loaded := 0
	for _, f := range files {
		bundle, err := os.ReadFile(f) //nolint:gosec // G304: the path is RA configuration; reading it is the point
		if err != nil {
			return nil, err
		}
		if pool.AppendCertsFromPEM(bundle) {
			loaded++
		}
	}
	if loaded == 0 {
		return nil, fmt.Errorf("no certificates found in %s", path)
	}
	return pool, nil
}

func dirFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	return files, nil
}

// loadApple parses the single Apple root and checks its name, so a wrong
// file at RA_ATTEST_APPLE_ROOT (or a corrupted embed) fails loudly.
func loadApple(bundle []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle) {
		return nil, errors.New("no certificate in PEM")
	}
	cn, err := firstCN(bundle)
	if err != nil {
		return nil, err
	}
	if cn != appleRootCN {
		return nil, fmt.Errorf("subject CN %q, want %q", cn, appleRootCN)
	}
	return pool, nil
}

func firstCN(pemBytes []byte) (string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", errors.New("no PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse: %w", err)
	}
	return cert.Subject.CommonName, nil
}
