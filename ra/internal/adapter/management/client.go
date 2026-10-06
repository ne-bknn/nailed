// Package management is the RA's authenticated client of the VPN identity API.
package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

const requestTimeout = 10 * time.Second

// Client sends only verified identity facts. It cannot assign access groups.
type Client struct {
	base, token, issuer string
	http                *http.Client
}

// New requires HTTPS, except loopback HTTP for local development.
func New(base, token, issuer string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid management URL")
	}
	local := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return nil, errors.New("management URL requires HTTPS")
	}
	if token == "" || issuer == "" {
		return nil, errors.New("management token and OIDC issuer are required")
	}
	return &Client{
		base: strings.TrimRight(base, "/"), token: token, issuer: issuer,
		http: &http.Client{
			Timeout:       requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Register resolves a device using identity verified by this RA's configured issuer.
func (c *Client) Register(ctx context.Context, d domain.Device) (port.ManagementDevice, error) {
	req := struct {
		Owner struct {
			Issuer  string `json:"issuer"`
			Subject string `json:"subject"`
		} `json:"owner"`
		Platform string `json:"platform"`
	}{}
	req.Owner.Issuer, req.Owner.Subject = c.issuer, d.OwnerSubject
	req.Platform = string(d.Platform)
	var out port.ManagementDevice
	err := c.put(ctx, "/api/ra/devices/"+url.PathEscape(d.ID), req, &out)
	return out, err
}

// Publish includes terminal revocation state; old issuance retries cannot undo it.
func (c *Client) Publish(ctx context.Context, cert domain.Certificate) error {
	req := struct {
		PEM     string `json:"certificate_pem"`
		Revoked bool   `json:"revoked"`
	}{string(cert.ManagementPEM), cert.Status == domain.CertRevoked}
	path := "/api/ra/devices/" + url.PathEscape(cert.DeviceID) + "/certificates/" + url.PathEscape(cert.Serial)
	return c.put(ctx, path, req, nil)
}

func (c *Client) put(ctx context.Context, path string, body, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("management request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("management request returned HTTP %d", resp.StatusCode)
	}
	if out == nil {
		_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 128<<10))
		return err
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(out)
}
