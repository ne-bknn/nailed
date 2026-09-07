package testutil

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/go-jose/go-jose/v4"
)

// ACMEClient posts RFC 8555 §6.2 kid-authenticated JWS requests that
// x/crypto/acme cannot express — a device-attest-01 challenge response with
// a custom payload. Nonces come from HEAD newNonce; the flattened JSON
// serialization is used, as RFC 8555 §6.2 requires.
type ACMEClient struct {
	HTTP *http.Client
	// Key is the account key (ES256: an ECDSA P-256 key).
	Key crypto.Signer
	// KID is the account URL.
	KID string
	// NewNonceURL is the directory's newNonce.
	NewNonceURL string
}

// Post signs payload (marshaled as JSON) and posts it to url. The caller
// closes the body.
func (c *ACMEClient) Post(ctx context.Context, url string, payload any) (*http.Response, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	nonce, err := c.nonce(ctx)
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: c.Key, KeyID: c.KID}},
		(&jose.SignerOptions{}).WithHeader("nonce", nonce).WithHeader("url", url),
	)
	if err != nil {
		return nil, fmt.Errorf("acme jws signer: %w", err)
	}
	jws, err := signer.Sign(body)
	if err != nil {
		return nil, fmt.Errorf("acme jws sign: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewBufferString(jws.FullSerialize()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	return c.httpClient().Do(req)
}

// PostJSON posts and decodes the JSON response into out (a problem document
// on error statuses). It returns the HTTP status.
func (c *ACMEClient) PostJSON(ctx context.Context, url string, payload, out any) (int, error) {
	resp, err := c.Post(ctx, url, payload)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode response %q: %w", raw, err)
		}
	}
	return resp.StatusCode, nil
}

func (c *ACMEClient) nonce(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.NewNonceURL, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", errors.New("newNonce returned no Replay-Nonce")
	}
	return nonce, nil
}

func (c *ACMEClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// Thumbprint is the RFC 7638 SHA-256 JWK thumbprint of a public key,
// base64url without padding.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// KeyAuthorization is the RFC 8555 §8.1 value token "." thumbprint(account
// key) — the attestation nonce (docs/ATTESTATION.md §1).
func KeyAuthorization(token string, accountKey crypto.PublicKey) (string, error) {
	tp, err := Thumbprint(accountKey)
	if err != nil {
		return "", err
	}
	return token + "." + tp, nil
}
