package signerd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

// Client is the management-domain signer transport. Recovery mode is exposed
// only through RefreshCRLs, never as an arbitrary HTTP request facility.
type Client struct {
	base     string
	http     *http.Client
	recovery *http.Client
}

// NewClient authenticates the exact signer identity as well as its TLS hostname.
func NewClient(base, identity string, certificate tls.Certificate, roots *x509.CertPool, lists *mtls.CRLs) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, ErrInvalid
	}
	i, err := mtls.ParseIdentity(identity)
	if err != nil || i.Service != "signer" {
		return nil, ErrInvalid
	}
	normal, err := mtls.Client(certificate, roots, identity, lists, false)
	if err != nil {
		return nil, err
	}
	recovery, err := mtls.Client(certificate, roots, identity, lists, true)
	if err != nil {
		return nil, err
	}
	return &Client{base: strings.TrimSuffix(base, "/"), http: normal, recovery: recovery}, nil
}
func (c *Client) request(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("signer returned HTTP %d", response.StatusCode)
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(out); err != nil {
		return err
	}
	if err = decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

// Issue is for control-authorized VPN client issuance only.
func (c *Client) Issue(ctx context.Context, r Request) (Result, error) {
	var out Result
	err := c.request(ctx, http.MethodPost, "/api/v1/certificates", r, &out)
	return out, err
}

// Renew preserves the authenticated service's authority while permitting a new key.
func (c *Client) Renew(ctx context.Context, r Renewal) (Result, error) {
	var out Result
	err := c.request(ctx, http.MethodPost, "/api/v1/renew", r, &out)
	return out, err
}

// Revoke records a control-authorized VPN certificate revocation.
func (c *Client) Revoke(ctx context.Context, r RevokeRequest) (RevocationResult, error) {
	var out RevocationResult
	err := c.request(ctx, http.MethodPost, "/api/v1/revocations", r, &out)
	return out, err
}

// Lookup recovers a caller-scoped request result.
func (c *Client) Lookup(ctx context.Context, id string) (Result, error) {
	if !identifier.MatchString(id) {
		return Result{}, ErrInvalid
	}
	var out Result
	err := c.request(ctx, http.MethodGet, "/api/v1/requests/"+id, nil, &out)
	return out, err
}

// RefreshCRLs uses chain/hostname/identity authentication without cached-CRL
// enforcement, then verifies each signed object before durable installation.
func (c *Client) RefreshCRLs(ctx context.Context, dir string, lists *mtls.CRLs) error {
	return c.refreshCRLs(ctx, dir, lists, []string{"management", "vpn"})
}
func (c *Client) refreshCRLs(ctx context.Context, dir string, lists *mtls.CRLs, domains []string) error {
	for _, domain := range domains {
		for _, part := range []string{"root", "issuer"} {
			name := domain
			if part == "root" {
				name += "-root"
			}
			certRaw, err := os.ReadFile(filepath.Join(dir, domain, part+".pem"))
			if err != nil {
				return err
			}
			issuer, err := pki.Certificate(certRaw)
			if err != nil {
				return err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/crls/"+name, nil)
			if err != nil {
				return err
			}
			response, err := c.recovery.Do(req)
			if err != nil {
				return err
			}
			raw, readErr := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
			closeErr := response.Body.Close()
			if response.StatusCode != http.StatusOK {
				return fmt.Errorf("CRL fetch returned HTTP %d", response.StatusCode)
			}
			if readErr != nil {
				return readErr
			}
			if closeErr != nil {
				return closeErr
			}
			if len(raw) > 8<<20 {
				return ErrInvalid
			}
			if err = lists.Install(issuer, raw, filepath.Join(dir, domain, part+".crl"), time.Now()); err != nil {
				return err
			}
		}
	}
	return nil
}

// RenewService writes a new key/CSR generation, validates the returned authority,
// then atomically switches a small current-generation pointer. A crash never
// exposes a certificate paired with the wrong key. Retry IDs are durable paths.
func RenewService(ctx context.Context, base, expected, trustDir, serviceDir, requestID string) (Result, error) {
	if !identifier.MatchString(requestID) {
		return Result{}, ErrInvalid
	}
	unlock, err := directoryLock(serviceDir)
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	cert, err := ServiceCertificate(serviceDir)
	if err != nil {
		return Result{}, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return Result{}, err
	}
	rootPool, lists, err := Trust(trustDir)
	if err != nil {
		return Result{}, err
	}
	client, err := NewClient(base, expected, cert, rootPool, lists)
	if err != nil {
		return Result{}, err
	}
	if err = client.refreshCRLs(ctx, trustDir, lists, []string{"management"}); err != nil {
		return Result{}, err
	}
	dir := filepath.Join(serviceDir, "renewals", requestID)
	if err = privateDirectory(dir); err != nil {
		return Result{}, err
	}
	source := filepath.Join(dir, "source")
	// A completed pointer makes retries independent of the replaced credential.
	current, _ := os.ReadFile(filepath.Join(serviceDir, "current"))
	if string(current) == requestID {
		return Result{Fingerprint: pki.Fingerprint(leaf.Raw), CertificatePEM: pki.PEMCertificate(leaf.Raw)}, nil
	}
	if err = immutableFile(source, []byte(pki.Fingerprint(leaf.Raw))); err != nil {
		return Result{}, err
	}
	key, err := ensureKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		return Result{}, err
	}
	csrPath := filepath.Join(dir, "request.der")
	csr, err := os.ReadFile(csrPath)
	if errors.Is(err, os.ErrNotExist) {
		csr, err = pki.NewCSR(key)
		if err == nil {
			err = immutableFile(csrPath, csr)
		}
	}
	if err != nil {
		return Result{}, err
	}
	result, err := client.Renew(ctx, Renewal{RequestID: requestID, CSR: csr})
	if err != nil {
		return Result{}, err
	}
	newLeaf, err := pki.Certificate([]byte(result.CertificatePEM))
	if err != nil {
		return Result{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return Result{}, err
	}
	if !bytes.Equal(pub, newLeaf.RawSubjectPublicKeyInfo) || pki.Fingerprint(newLeaf.Raw) != result.Fingerprint {
		return Result{}, ErrConflict
	}
	oldID, err := mtls.CertificateIdentity(leaf)
	if err != nil {
		return Result{}, err
	}
	newID, err := mtls.CertificateIdentity(newLeaf)
	if err != nil || oldID != newID {
		return Result{}, ErrForbidden
	}
	if !equalAuthority(leaf, newLeaf) {
		return Result{}, ErrForbidden
	}
	issuer, err := pki.Certificate([]byte(result.IssuerPEM))
	if err != nil {
		return Result{}, err
	}
	intermediates := x509.NewCertPool()
	intermediates.AddCert(issuer)
	if _, err = newLeaf.Verify(x509.VerifyOptions{Roots: rootPool, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return Result{}, err
	}
	if err = immutableFile(filepath.Join(dir, "certificate.pem"), []byte(result.CertificatePEM+result.IssuerPEM)); err != nil {
		return Result{}, err
	}
	if err = mtls.WriteFile(filepath.Join(serviceDir, "current"), []byte(requestID), 0o600); err != nil {
		return Result{}, err
	}
	return result, nil
}

func equalAuthority(a, b *x509.Certificate) bool {
	// DER SAN/EKU fields are generated canonically by the signer; compare the
	// parsed values to avoid permitting extra privileges in a renewal response.
	if a.Subject.String() != b.Subject.String() || a.KeyUsage != b.KeyUsage || b.IsCA || len(a.ExtKeyUsage) != len(b.ExtKeyUsage) || len(a.DNSNames) != len(b.DNSNames) || len(a.IPAddresses) != len(b.IPAddresses) {
		return false
	}
	for i, v := range a.ExtKeyUsage {
		if b.ExtKeyUsage[i] != v {
			return false
		}
	}
	for i, v := range a.DNSNames {
		if b.DNSNames[i] != v {
			return false
		}
	}
	for i, v := range a.IPAddresses {
		if !b.IPAddresses[i].Equal(v) {
			return false
		}
	}
	return true
}
