// Package enroll implements the nailed client side of the tier-1 flow
// (ra/PLAN.md §8): OIDC login (auth-code + PKCE over an RFC 8252 loopback
// redirect), EAB exchange against the RA portal, and ACME enrollment. Pure Go
// and platform-agnostic — hardware specifics come in through callbacks.
//
// The agent never validates the ID token; it only obtains and relays it. The
// RA is the verifying party.
package enroll

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// LoginConfig parameterizes the browser login.
type LoginConfig struct {
	Issuer   string
	ClientID string
	// OpenURL opens the system browser; nil uses the OS default opener. The
	// URL is always printed to Out as a fallback.
	OpenURL func(url string) error
	// Out receives user-facing progress lines; nil means os.Stderr.
	Out io.Writer
	// HTTPClient overrides the client used for discovery and token exchange.
	HTTPClient *http.Client
}

type discoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
}

// Login runs the auth-code + PKCE flow and returns the raw ID token.
func Login(ctx context.Context, cfg LoginConfig) (string, error) {
	out := cfg.Out
	if out == nil {
		out = os.Stderr
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	doc, err := discover(ctx, client, cfg.Issuer)
	if err != nil {
		return "", err
	}

	verifier, err := randomToken(32)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state, err := randomToken(16)
	if err != nil {
		return "", err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("enroll: loopback listener: %w", err)
	}
	defer ln.Close()
	redirectURI := fmt.Sprintf("http://%s/callback", ln.Addr().String())

	type callback struct {
		code string
		err  error
	}
	results := make(chan callback, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		res := callback{code: q.Get("code")}
		switch {
		case q.Get("state") != state:
			res.err = fmt.Errorf("enroll: state mismatch in callback")
		case q.Get("error") != "":
			res.err = fmt.Errorf("enroll: idp returned %q: %s", q.Get("error"), q.Get("error_description"))
		case res.code == "":
			res.err = fmt.Errorf("enroll: callback without code")
		}
		if res.err != nil {
			http.Error(w, res.err.Error(), http.StatusBadRequest)
		} else {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>Login complete — you can close this tab and return to the terminal.</body></html>")
		}
		select {
		case results <- res:
		default:
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()

	authURL := doc.AuthorizationEndpoint + "?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {cfg.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid email"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	fmt.Fprintf(out, "Open the following URL to log in (a browser should open automatically):\n\n  %s\n\n", authURL)
	open := cfg.OpenURL
	if open == nil {
		open = openBrowser
	}
	if err := open(authURL); err != nil {
		fmt.Fprintf(out, "could not open a browser (%v) — use the URL above\n", err)
	}

	var cb callback
	select {
	case cb = <-results:
	case <-ctx.Done():
		return "", fmt.Errorf("enroll: waiting for login: %w", ctx.Err())
	}
	if cb.err != nil {
		return "", cb.err
	}

	return exchangeCode(ctx, client, doc.TokenEndpoint, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {cb.code},
		"redirect_uri":  {redirectURI},
		"client_id":     {cfg.ClientID},
		"code_verifier": {verifier},
	})
}

func discover(ctx context.Context, client *http.Client, issuer string) (discoveryDoc, error) {
	wellKnown := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return discoveryDoc{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return discoveryDoc{}, fmt.Errorf("enroll: oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return discoveryDoc{}, fmt.Errorf("enroll: oidc discovery: HTTP %d", resp.StatusCode)
	}
	var doc discoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return discoveryDoc{}, fmt.Errorf("enroll: oidc discovery: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" {
		return discoveryDoc{}, fmt.Errorf("enroll: oidc discovery: incomplete document")
	}
	return doc, nil
}

func exchangeCode(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("enroll: token exchange: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("enroll: token exchange: HTTP %d: %s", resp.StatusCode, body)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", fmt.Errorf("enroll: token exchange: %w", err)
	}
	if tok.IDToken == "" {
		return "", fmt.Errorf("enroll: token response has no id_token")
	}
	return tok.IDToken, nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("enroll: rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
