package enroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchPortalConfig(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /portal/config", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": "https://idp.corp.test", "client_id": "nailed",
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg, err := FetchPortalConfig(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("FetchPortalConfig: %v", err)
	}
	if cfg.Issuer != "https://idp.corp.test" || cfg.ClientID != "nailed" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestMintEAB(t *testing.T) {
	hmac := []byte("0123456789abcdef0123456789abcdef")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /portal/eab", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		var body struct {
			Tier string `json:"tier"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Tier != "tier1" {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"key_id":    "kid-1",
			"hmac_key":  base64.RawURLEncoding.EncodeToString(hmac),
			"directory": "https://ra.corp.test/acme/tier1/directory",
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	eab, err := MintEAB(context.Background(), srv.Client(), srv.URL, "tok", "tier1")
	if err != nil {
		t.Fatalf("MintEAB: %v", err)
	}
	if eab.KeyID != "kid-1" || !bytes.Equal(eab.HMACKey, hmac) ||
		eab.Directory != "https://ra.corp.test/acme/tier1/directory" {
		t.Fatalf("eab = %+v", eab)
	}

	if _, err := MintEAB(context.Background(), srv.Client(), srv.URL, "wrong", "tier1"); err == nil {
		t.Fatal("MintEAB with bad token succeeded")
	}
}
