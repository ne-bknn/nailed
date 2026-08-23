// Package openbao implements port.CAGateway over the OpenBao PKI secrets
// engine (PLAN.md §2, §7): sign on the tier roles, read ca_chain, revoke,
// fetch the CRL. Auth (AppRole in production, root token in tests) is the
// caller's concern — the gateway takes a ready client.
package openbao

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	api "github.com/openbao/openbao/api/v2"

	"github.com/ne-bknn/nailed/ra/internal/port"
)

// Gateway talks to one PKI mount (the issuing intermediate).
type Gateway struct {
	client *api.Client
	mount  string
}

// New returns a Gateway over the given mount (e.g. "pki_int").
func New(client *api.Client, mount string) *Gateway {
	return &Gateway{client: client, mount: mount}
}

// LoginAppRole authenticates the client via AppRole (PLAN.md §7) and installs
// the returned token on it.
func LoginAppRole(ctx context.Context, client *api.Client, roleID, secretID string) error {
	secret, err := client.Logical().WriteWithContext(ctx, "auth/approle/login", map[string]interface{}{
		"role_id":   roleID,
		"secret_id": secretID,
	})
	if err != nil {
		return fmt.Errorf("openbao: approle login: %w", err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return fmt.Errorf("openbao: approle login returned no token")
	}
	client.SetToken(secret.Auth.ClientToken)
	return nil
}

// Sign implements port.CAGateway. The role caps everything we ask for; the
// request carries only what PolicyService derived. CSR subject/SANs are
// ignored (use_csr_common_name=false on the role) — PLAN.md §9.
func (g *Gateway) Sign(ctx context.Context, req port.SignRequest) (port.IssuedCert, error) {
	secret, err := g.client.Logical().WriteWithContext(ctx, g.mount+"/sign/"+req.Role, map[string]interface{}{
		"csr":                  string(req.CSR),
		"common_name":          req.CommonName,
		"ttl":                  fmt.Sprintf("%ds", int(req.TTL.Seconds())),
		"exclude_cn_from_sans": true,
	})
	if err != nil {
		return port.IssuedCert{}, fmt.Errorf("openbao: sign via role %q: %w", req.Role, err)
	}

	cert, err := stringField(secret, "certificate")
	if err != nil {
		return port.IssuedCert{}, fmt.Errorf("openbao: sign response: %w", err)
	}
	serial, err := stringField(secret, "serial_number")
	if err != nil {
		return port.IssuedCert{}, fmt.Errorf("openbao: sign response: %w", err)
	}

	var chain []byte
	if raw, ok := secret.Data["ca_chain"].([]interface{}); ok {
		for _, c := range raw {
			s, ok := c.(string)
			if !ok {
				return port.IssuedCert{}, fmt.Errorf("openbao: sign response: ca_chain element is %T, not string", c)
			}
			chain = append(chain, []byte(s)...)
			chain = append(chain, '\n')
		}
	}

	expiration, err := numberField(secret, "expiration")
	if err != nil {
		return port.IssuedCert{}, fmt.Errorf("openbao: sign response: %w", err)
	}

	return port.IssuedCert{
		CertPEM:  []byte(cert),
		ChainPEM: chain,
		Serial:   serial,
		NotAfter: time.Unix(expiration, 0),
	}, nil
}

// Certificate implements port.CAGateway.
func (g *Gateway) Certificate(ctx context.Context, serial string) ([]byte, error) {
	secret, err := g.client.Logical().ReadWithContext(ctx, g.mount+"/cert/"+serial)
	if err != nil {
		return nil, fmt.Errorf("openbao: read cert %s: %w", serial, err)
	}
	cert, err := stringField(secret, "certificate")
	if err != nil {
		return nil, fmt.Errorf("openbao: cert response: %w", err)
	}
	return []byte(cert), nil
}

// CAChain implements port.CAGateway.
func (g *Gateway) CAChain(ctx context.Context) ([]byte, error) {
	secret, err := g.client.Logical().ReadWithContext(ctx, g.mount+"/cert/ca_chain")
	if err != nil {
		return nil, fmt.Errorf("openbao: read ca_chain: %w", err)
	}
	chain, err := stringField(secret, "certificate")
	if err != nil {
		return nil, fmt.Errorf("openbao: ca_chain response: %w", err)
	}
	return []byte(chain), nil
}

// Revoke implements port.CAGateway. OpenBao rebuilds the CRL on revocation
// (auto-rebuild off, PLAN.md §7), so a subsequent CRL fetch reflects it.
func (g *Gateway) Revoke(ctx context.Context, serial string) (time.Time, error) {
	secret, err := g.client.Logical().WriteWithContext(ctx, g.mount+"/revoke", map[string]interface{}{
		"serial_number": serial,
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("openbao: revoke %s: %w", serial, err)
	}
	ts, err := numberField(secret, "revocation_time")
	if err != nil {
		return time.Time{}, fmt.Errorf("openbao: revoke response: %w", err)
	}
	return time.Unix(ts, 0), nil
}

// CRL implements port.CAGateway, returning the DER CRL from the raw endpoint.
func (g *Gateway) CRL(ctx context.Context) ([]byte, error) {
	resp, err := g.client.Logical().ReadRawWithContext(ctx, g.mount+"/crl")
	if err != nil {
		return nil, fmt.Errorf("openbao: fetch crl: %w", err)
	}
	defer resp.Body.Close()
	der, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("openbao: read crl body: %w", err)
	}
	return der, nil
}

// stringField extracts a required string from a secret's data.
func stringField(secret *api.Secret, key string) (string, error) {
	if secret == nil || secret.Data == nil {
		return "", fmt.Errorf("empty response")
	}
	v, ok := secret.Data[key].(string)
	if !ok || v == "" {
		return "", fmt.Errorf("missing field %q", key)
	}
	return v, nil
}

// numberField extracts a required unix-seconds value from a secret's data.
func numberField(secret *api.Secret, key string) (int64, error) {
	if secret == nil || secret.Data == nil {
		return 0, fmt.Errorf("empty response")
	}
	n, ok := secret.Data[key].(json.Number)
	if !ok {
		return 0, fmt.Errorf("missing field %q", key)
	}
	v, err := n.Int64()
	if err != nil {
		return 0, fmt.Errorf("field %q: %w", key, err)
	}
	return v, nil
}
