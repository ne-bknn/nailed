package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// AuthorizeEnrollment binds browser OIDC+MFA approval to both local keys.
// The returned value is usable only by the target enrollment endpoints, not service APIs.
func AuthorizeEnrollment(ctx context.Context, client *http.Client, raURL string, csrDER []byte, account crypto.Signer) (string, error) {
	cfg, e := FetchPortalConfig(ctx, client, raURL)
	if e != nil {
		return "", e
	}
	u, e := url.Parse(cfg.ControlURL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || u.Path != "" || cfg.GatewayID == "" || cfg.RAID == "" {
		return "", errors.New("target control enrollment configuration required")
	}
	csr, e := x509.ParseCertificateRequest(csrDER)
	if e != nil || csr.CheckSignature() != nil {
		return "", errors.New("valid device-key CSR required")
	}
	h := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	thumb, e := (&jose.JSONWebKey{Key: account.Public()}).Thumbprint(crypto.SHA256)
	if e != nil {
		return "", e
	}
	var start struct{ ID, Token, URL string }
	e = approvalRequest(ctx, client, cfg.ControlURL+"/auth/enrollment/start", map[string]string{
		"gateway_id": cfg.GatewayID, "ra_id": cfg.RAID,
		"key_hash": hex.EncodeToString(h[:]), "account_hash": base64.RawURLEncoding.EncodeToString(thumb),
	}, &start)
	if e != nil {
		return "", e
	}
	if start.ID == "" || start.Token == "" {
		return "", errors.New("invalid enrollment approval response")
	}
	link := cfg.ControlURL + "/auth/ui#enrollment=" + url.QueryEscape(start.ID)
	_, _ = fmt.Fprintln(os.Stderr, "Open", link, "and approve device request", start.ID)
	_ = openBrowser(ctx, link)
	return pollApproval(ctx, client, cfg.ControlURL, start.Token, hex.EncodeToString(h[:]), base64.RawURLEncoding.EncodeToString(thumb))
}

func pollApproval(ctx context.Context, client *http.Client, origin, token, keyHash, accountHash string) (string, error) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
			var grant struct {
				Person  string `json:"person_id"`
				Key     string `json:"key_hash"`
				Account string `json:"account_hash"`
			}
			if e := approvalRequest(ctx, client, origin+"/auth/enrollment/poll", map[string]string{"token": token}, &grant); e != nil {
				return "", e
			}
			if grant.Person != "" {
				if grant.Key != keyHash || grant.Account != accountHash {
					return "", errors.New("approved keys differ")
				}
				return "enrollment:" + token, nil
			}
		}
	}
}

func approvalRequest(ctx context.Context, client *http.Client, endpoint string, in, out any) error {
	raw, e := json.Marshal(in)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	// Do not follow redirects carrying an enrollment grant to another origin.
	secure := *client
	secure.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, e := secure.Do(req)
	if e != nil {
		return e
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enrollment approval HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out)
}

func portalAuthorization(token string) string {
	if grant, ok := strings.CutPrefix(token, "enrollment:"); ok {
		return "Enrollment " + grant
	}
	return "Bearer " + token
}
