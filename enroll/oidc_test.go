package enroll

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestLogin drives the full PKCE loop: discovery → auth redirect (the
// "browser" is an HTTP client following the redirect to the loopback
// callback) → code exchange with verifier check.
func TestLogin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var issuer string
	var seenChallenge string
	const code = "test-auth-code"

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/auth",
			"token_endpoint":         issuer + "/token",
		})
	})
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != "test-client" || q.Get("response_type") != "code" ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			http.Error(w, "bad auth request", http.StatusBadRequest)
			return
		}
		seenChallenge = q.Get("code_challenge")
		redirect, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		v := url.Values{"code": {code}, "state": {q.Get("state")}}
		//nolint:gosec // G710: test IdP echoes the redirect_uri it was given, simulating the real OAuth redirect
		http.Redirect(w, r, redirect.String()+"?"+v.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != seenChallenge {
			http.Error(w, "pkce verifier mismatch", http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("code") != code || r.PostForm.Get("grant_type") != "authorization_code" {
			http.Error(w, "bad token request", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": "id-token-123"})
	})

	idp := httptest.NewServer(mux)
	defer idp.Close()
	issuer = idp.URL

	token, err := Login(ctx, LoginConfig{
		Issuer:   issuer,
		ClientID: "test-client",
		Out:      io.Discard,
		// The "browser": follow the auth redirect chain to the loopback
		// callback.
		OpenURL: func(u string) error {
			go func() {
				//nolint:gosec // G107: test's stand-in browser fetches the loopback URL Login itself built
				resp, err := http.Get(u)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if token != "id-token-123" {
		t.Fatalf("token = %q, want id-token-123", token)
	}
}

// TestLoginRejectsTamperedState ensures a callback with the wrong state never
// yields a token.
func TestLoginRejectsTamperedState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/auth",
			"token_endpoint":         issuer + "/token",
		})
	})
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		v := url.Values{"code": {"c"}, "state": {"attacker-controlled"}}
		//nolint:gosec // G710: test IdP echoes the redirect_uri it was given, simulating the real OAuth redirect
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+v.Encode(), http.StatusFound)
	})

	idp := httptest.NewServer(mux)
	defer idp.Close()
	issuer = idp.URL

	_, err := Login(ctx, LoginConfig{
		Issuer:   issuer,
		ClientID: "test-client",
		Out:      io.Discard,
		OpenURL: func(u string) error {
			go func() {
				//nolint:gosec // G107: test's stand-in browser fetches the loopback URL Login itself built
				resp, err := http.Get(u)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "state mismatch") {
		t.Fatalf("err = %v, want state mismatch", err)
	}
}
