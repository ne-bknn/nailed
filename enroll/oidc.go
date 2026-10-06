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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// defaultHTTPTimeout bounds discovery and token-exchange requests when the
// caller does not supply an HTTPClient.
const defaultHTTPTimeout = 30 * time.Second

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

// pkceParams is the PKCE verifier/challenge pair plus the CSRF state for one
// login attempt.
type pkceParams struct {
	verifier  string
	challenge string
	state     string
}

func newPKCEParams() (pkceParams, error) {
	verifier, err := randomToken(32)
	if err != nil {
		return pkceParams{}, err
	}
	state, err := randomToken(16)
	if err != nil {
		return pkceParams{}, err
	}
	sum := sha256.Sum256([]byte(verifier))
	return pkceParams{
		verifier:  verifier,
		challenge: base64.RawURLEncoding.EncodeToString(sum[:]),
		state:     state,
	}, nil
}

// Login runs the auth-code + PKCE flow and returns the raw ID token.
func Login(ctx context.Context, cfg LoginConfig) (string, error) {
	out := cfg.Out
	if out == nil {
		out = os.Stderr
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	doc, err := discover(ctx, client, cfg.Issuer)
	if err != nil {
		return "", err
	}

	pkce, err := newPKCEParams()
	if err != nil {
		return "", err
	}

	lc, err := newLoopbackCallback(ctx, pkce.state)
	if err != nil {
		return "", err
	}
	defer lc.Close()

	handOffToBrowser(ctx, cfg, out, buildAuthURL(doc, cfg, pkce, lc.redirectURI))

	cb, err := lc.wait(ctx)
	if err != nil {
		return "", err
	}
	if cb.err != nil {
		return "", cb.err
	}

	return exchangeCode(ctx, client, doc.TokenEndpoint, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {cb.code},
		"redirect_uri":  {lc.redirectURI},
		"client_id":     {cfg.ClientID},
		"code_verifier": {pkce.verifier},
	})
}

// callbackResult carries the outcome of the loopback redirect: either an
// authorization code or an error explaining why one never arrived.
type callbackResult struct {
	code string
	err  error
}

// loopbackCallback is the RFC 8252 loopback redirect listener: it serves a
// single /callback request, validates state, and delivers the result.
type loopbackCallback struct {
	srv         *http.Server
	redirectURI string
	results     chan callbackResult
}

// newLoopbackCallback binds an ephemeral localhost listener and starts
// serving the OAuth redirect callback in the background.
func newLoopbackCallback(ctx context.Context, state string) (*loopbackCallback, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("enroll: loopback listener: %w", err)
	}

	results := make(chan callbackResult, 1)
	srv := &http.Server{Handler: callbackHandler(state, results)}
	go func() { _ = srv.Serve(ln) }()

	return &loopbackCallback{
		srv:         srv,
		redirectURI: fmt.Sprintf("http://%s/callback", ln.Addr().String()),
		results:     results,
	}, nil
}

// Close shuts down the loopback server. The error is uninteresting: the
// login has already succeeded or failed by the time this runs.
func (lc *loopbackCallback) Close() { _ = lc.srv.Close() }

// wait blocks until the browser completes the redirect, or ctx is done.
func (lc *loopbackCallback) wait(ctx context.Context) (callbackResult, error) {
	select {
	case cb := <-lc.results:
		return cb, nil
	case <-ctx.Done():
		return callbackResult{}, fmt.Errorf("enroll: waiting for login: %w", ctx.Err())
	}
}

// callbackHandler builds the /callback HTTP handler that validates state and
// hands the result to Login via results.
func callbackHandler(state string, results chan<- callbackResult) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		res := callbackResult{code: q.Get("code")}
		switch {
		case q.Get("state") != state:
			res.err = errors.New("enroll: state mismatch in callback")
		case q.Get("error") != "":
			res.err = fmt.Errorf("enroll: idp returned %q: %s", q.Get("error"), q.Get("error_description"))
		case res.code == "":
			res.err = errors.New("enroll: callback without code")
		}
		if res.err != nil {
			http.Error(w, res.err.Error(), http.StatusBadRequest)
		} else {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			const doneMsg = "<html><body>Login complete — you can close this tab " +
				"and return to the terminal.</body></html>"
			_, _ = fmt.Fprint(w, doneMsg)
		}
		select {
		case results <- res:
		default:
		}
	}
}

// buildAuthURL constructs the authorization-endpoint request URL for the
// PKCE flow.
func buildAuthURL(doc discoveryDoc, cfg LoginConfig, pkce pkceParams, redirectURI string) string {
	return doc.AuthorizationEndpoint + "?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {cfg.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid profile email"},
		"state":                 {pkce.state},
		"code_challenge":        {pkce.challenge},
		"code_challenge_method": {"S256"},
	}.Encode()
}

// handOffToBrowser prints the login URL and opens it in the system browser,
// falling back to manual copy/paste if that fails.
func handOffToBrowser(ctx context.Context, cfg LoginConfig, out io.Writer, authURL string) {
	_, _ = fmt.Fprintf(out, "Open the following URL to log in (a browser should open automatically):\n\n  %s\n\n",
		authURL)
	open := cfg.OpenURL
	if open == nil {
		open = func(u string) error { return openBrowser(ctx, u) }
	}
	if err := open(authURL); err != nil {
		_, _ = fmt.Fprintf(out, "could not open a browser (%v) — use the URL above\n", err)
	}
}

func discover(ctx context.Context, client *http.Client, issuer string) (discoveryDoc, error) {
	wellKnown := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, http.NoBody)
	if err != nil {
		return discoveryDoc{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return discoveryDoc{}, fmt.Errorf("enroll: oidc discovery: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return discoveryDoc{}, fmt.Errorf("enroll: oidc discovery: HTTP %d", resp.StatusCode)
	}
	var doc discoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return discoveryDoc{}, fmt.Errorf("enroll: oidc discovery: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" {
		return discoveryDoc{}, errors.New("enroll: oidc discovery: incomplete document")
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
	defer func() { _ = resp.Body.Close() }()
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
		return "", errors.New("enroll: token response has no id_token")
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
