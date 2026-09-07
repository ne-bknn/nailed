package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	"golang.org/x/crypto/acme"
)

// The challenge POST is hand-built because x/crypto/acme cannot send a
// payload (Accept posts {}): an RFC 8555 §6.2 JWS in flattened JSON with the
// protected header {alg, kid, nonce, url} and the challenge response JSON as
// payload (docs/ATTESTATION.md §4).

// maxProblemBody bounds how much of an error response is read.
const maxProblemBody = 1 << 16

// jwsAlgorithm picks the JWS alg for the account key: ES256 for P-256,
// RS256 for RSA (RFC 8555 §6.2 recommends exactly these two).
func jwsAlgorithm(pub crypto.PublicKey) (jose.SignatureAlgorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return "", fmt.Errorf("enroll: account key curve %s is not P-256", k.Curve.Params().Name)
		}
		return jose.ES256, nil
	case *rsa.PublicKey:
		return jose.RS256, nil
	default:
		return "", fmt.Errorf("enroll: unsupported account key type %T", pub)
	}
}

// staticNonce feeds one pre-fetched nonce into go-jose's signer.
type staticNonce string

// Nonce implements jose.NonceSource.
func (n staticNonce) Nonce() (string, error) { return string(n), nil }

// signChallenge produces the flattened JWS for a challenge POST.
func signChallenge(key crypto.Signer, accountURL, nonce, chalURL string, payload []byte) ([]byte, error) {
	alg, err := jwsAlgorithm(key.Public())
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: alg, Key: cryptosigner.Opaque(key)},
		&jose.SignerOptions{
			NonceSource: staticNonce(nonce),
			ExtraHeaders: map[jose.HeaderKey]any{
				"url": chalURL,
				"kid": accountURL,
			},
		},
	)
	if err != nil {
		return nil, fmt.Errorf("enroll: jws signer: %w", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return nil, fmt.Errorf("enroll: sign challenge: %w", err)
	}
	return []byte(jws.FullSerialize()), nil
}

// fetchNonce gets a fresh Replay-Nonce from the newNonce resource
// (RFC 8555 §7.2).
func fetchNonce(ctx context.Context, client *http.Client, nonceURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, nonceURL, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("enroll: fetch nonce: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProblemBody))
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", fmt.Errorf("enroll: fetch nonce: HTTP %d without Replay-Nonce", resp.StatusCode)
	}
	return nonce, nil
}

// postChallenge signs payload under the account key and POSTs it to the
// challenge URL. A problem document comes back as *acme.Error so callers
// can inspect the ACME error type (badAttestationStatement, badNonce, ...).
func postChallenge(
	ctx context.Context, client *http.Client, key crypto.Signer, accountURL, nonceURL, chalURL string, payload []byte,
) error {
	nonce, err := fetchNonce(ctx, client, nonceURL)
	if err != nil {
		return err
	}
	body, err := signChallenge(key, accountURL, nonce, chalURL, payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, chalURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("enroll: post challenge: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 == 2 && !isProblem(resp) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProblemBody))
		return nil
	}
	return responseProblem(resp)
}

func isProblem(resp *http.Response) bool {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return err == nil && mt == "application/problem+json"
}

// responseProblem turns an error response into *acme.Error, mirroring what
// x/crypto/acme produces for its own requests.
func responseProblem(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxProblemBody))
	ae := &acme.Error{StatusCode: resp.StatusCode, Header: resp.Header}
	var doc struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Type == "" {
		ae.ProblemType = "urn:ietf:params:acme:error:serverInternal"
		ae.Detail = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
		return ae
	}
	ae.ProblemType, ae.Detail = doc.Type, doc.Detail
	return ae
}
