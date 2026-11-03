package signerd

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

// LoadEngine verifies public trust and private key bindings before opening an
// online signer. Offline keys are neither read nor required.
func LoadEngine(ctx context.Context, s *Store, dir string, limits Limits) (*Engine, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "bootstrap.json"))
	if err != nil {
		return nil, err
	}
	var o BootstrapOptions
	if err = json.Unmarshal(raw, &o); err != nil {
		return nil, err
	}
	var issuers []Issuer
	var roots []byte
	for _, domain := range []string{"vpn", "management"} {
		rootRaw, err := os.ReadFile(filepath.Join(dir, domain, "root.pem"))
		if err != nil {
			return nil, err
		}
		root, err := pki.Certificate(rootRaw)
		if err != nil {
			return nil, err
		}
		if err = root.CheckSignatureFrom(root); err != nil {
			return nil, err
		}
		issuerRaw, err := os.ReadFile(filepath.Join(dir, domain, "issuer.pem"))
		if err != nil {
			return nil, err
		}
		issuer, err := pki.Certificate(issuerRaw)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		pool.AddCert(root)
		if _, err = issuer.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			return nil, err
		}

		rootCRL, err := os.ReadFile(filepath.Join(dir, domain, "root.crl"))
		if err != nil {
			return nil, err
		}
		var revocations mtls.CRLs
		if err = revocations.Accept(root, rootCRL, time.Now()); err != nil {
			return nil, err
		}
		if err = revocations.Check([]*x509.Certificate{issuer, root}, time.Now()); err != nil {
			return nil, err
		}
		key, err := pki.ReadKey(filepath.Join(dir, domain, "key.pem"))
		if err != nil {
			return nil, err
		}
		roots = append(roots, root.Raw...)
		issuers = append(issuers, Issuer{ID: domain, Certificate: issuer, Key: key, KeyReference: domain + "/key.pem"})
	}
	if err = s.RegisterInstallation(ctx, o.Installation, pki.Fingerprint(roots)); err != nil {
		return nil, err
	}
	engine, err := New(ctx, s, o.Installation, issuers, limits)
	if err != nil {
		return nil, err
	}
	engine.verifyIssuer = func(domain string) error {
		rootRaw, err := os.ReadFile(filepath.Join(dir, domain, "root.pem"))
		if err != nil {
			return err
		}
		root, err := pki.Certificate(rootRaw)
		if err != nil {
			return err
		}
		lists := &mtls.CRLs{}
		if err = lists.Load(root, filepath.Join(dir, domain, "root.crl"), time.Now()); err != nil {
			return err
		}
		return lists.Check([]*x509.Certificate{engine.issuers[domain].Certificate, root}, time.Now())
	}
	return engine, nil
}

// RefreshLocalCRLs publishes issuer CRLs for colocated consumers and refreshes
// the server's authorization view. The database is always published first.
func (e *Engine) RefreshLocalCRLs(ctx context.Context, dir string, lists *mtls.CRLs) error {
	var failures []error
	for _, domain := range []string{"vpn", "management"} {
		der, err := e.RefreshCRL(ctx, domain, false)
		if err == nil {
			err = lists.Install(e.issuers[domain].Certificate, der, filepath.Join(dir, domain, "issuer.crl"), time.Now())
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	rootRaw, err := os.ReadFile(filepath.Join(dir, "management", "root.pem"))
	if err == nil {
		var root *x509.Certificate
		root, err = pki.Certificate(rootRaw)
		if err == nil {
			err = lists.Load(root, filepath.Join(dir, "management", "root.crl"), time.Now())
		}
	}
	if err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}
