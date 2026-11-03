// Package control uses the target control API exclusively; it has no signer or OIDC fallback.
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/enrollment"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/gateway"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/signerclient"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

const maxResponseSize = 1 << 20

// Client connects the RA to its explicitly provisioned control authority.
type Client struct {
	URL, Identity string
	Runtime       *signerclient.ServiceRuntime
}

func (c *Client) request(ctx context.Context, method, path string, in, out any) error {
	u, e := url.Parse(c.URL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("control HTTPS origin required")
	}
	raw, e := json.Marshal(in)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.URL, "/")+path, bytes.NewReader(raw))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	resp, e := c.Runtime.Client(c.Identity).Do(req)
	if e != nil {
		return e
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return port.ErrEnrollmentDenied
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("control authorization HTTP %d", resp.StatusCode)
	}
	return gateway.Decode(resp.Body, maxResponseSize, out)
}

// Verify accepts only an opaque approved enrollment grant. It never verifies OIDC tokens.
func (c *Client) Verify(ctx context.Context, token string) (domain.Identity, error) {
	var g enrollment.Grant
	e := c.request(ctx, "POST", "/api/v1/enrollment/grant", map[string]string{"token": token}, &g)
	if e != nil || g.PersonID == "" {
		return domain.Identity{}, errors.New("approved enrollment grant required")
	}
	return domain.Identity{Subject: g.PersonID}, nil
}

// AuthorizeAccount checks control approval before account creation or order placement.
func (c *Client) AuthorizeAccount(ctx context.Context, person, account string, existing bool) error {
	var out struct {
		OK bool `json:"ok"`
	}
	return c.request(ctx, "POST", "/api/v1/enrollment/account", map[string]any{
		"person_id": person, "account_hash": account, "existing": existing,
	}, &out)
}

// Sign submits verified attestation and CSR bindings to control.
func (c *Client) Sign(ctx context.Context, r port.SignRequest) (port.IssuedCert, error) {
	block, _ := pem.Decode(r.CSR)
	if block == nil {
		return port.IssuedCert{}, errors.New("CSR required")
	}
	var out enrollment.Certificate
	e := c.request(ctx, "POST", "/api/v1/enrollment/issue", enrollment.Issue{
		RequestID: r.OrderID, PersonID: r.PersonID, AccountHash: r.AccountHash,
		DeviceID: r.DeviceID, CSR: block.Bytes, AttestedKey: r.AttestedKey,
	}, &out)
	return port.IssuedCert{CertPEM: []byte(out.PEM), ChainPEM: []byte(out.Chain), Serial: out.Serial, NotAfter: out.NotAfter}, e
}

// Certificate retrieves a currently authorized certificate through control.
func (c *Client) Certificate(ctx context.Context, serial string) ([]byte, error) {
	var out enrollment.Certificate
	e := c.request(ctx, "GET", "/api/v1/enrollment/certificates/"+url.PathEscape(serial), nil, &out)
	return []byte(out.PEM), e
}

// CAChain reads the provisioned VPN issuer and root bundle.
func (c *Client) CAChain(_ context.Context) ([]byte, error) {
	var chain []byte
	for _, part := range []string{"issuer.pem", "root.pem"} {
		//nolint:gosec // Fixed public bundle filenames under the operator-provisioned trust directory.
		raw, e := os.ReadFile(filepath.Join(c.Runtime.TrustDir, "vpn", part))
		if e != nil {
			return nil, e
		}
		chain = append(chain, raw...)
	}
	return chain, nil
}

// CRL reads the continuously refreshed public VPN revocation list.
func (c *Client) CRL(_ context.Context) ([]byte, error) {
	return os.ReadFile(filepath.Join(c.Runtime.TrustDir, "vpn", "issuer.crl"))
}

// Revoke records a revocation in control and forwards it to the signer.
func (c *Client) Revoke(ctx context.Context, serial string) (time.Time, error) {
	var out signerclient.RevocationResult
	e := c.request(ctx, "POST", "/api/v1/enrollment/certificates/"+url.PathEscape(serial)+"/revoke", struct{}{}, &out)
	return out.RevokedAt, e
}
