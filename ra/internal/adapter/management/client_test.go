package management_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ne-bknn/nailed/ra/internal/adapter/management"
	"github.com/ne-bknn/nailed/ra/internal/domain"
)

func TestWireContract(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPut || r.Header.Get("Authorization") != "Bearer secret" {
			t.Error("method/auth mismatch")
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		switch r.URL.Path {
		case "/api/ra/people":
			if body["issuer"] != "https://id.example" || body["subject"] != "alice" || body["display_name"] != "Alice" || body["preferred_username"] != "asmith" || body["email"] != "alice@example.com" || body["email_verified"] != any(true) || len(body) != 6 {
				t.Errorf("profile=%v", body)
			}
		case "/api/ra/devices/hw":
			owner, ok := body["owner"].(map[string]any)
			if !ok || owner["issuer"] != "https://id.example" || owner["subject"] != "alice" || body["platform"] != "linux" || len(body) != 2 {
				t.Errorf("registration=%v", body)
			}
			_, _ = w.Write([]byte(`{"device_id":"d_1","person_id":"p_1","ra_id":"ra1","ra_device_id":"hw","certificate_cn":"device-stable","vpn_ip":"10.20.0.10","enabled":true,"owner_enabled":true,"ready":false}`))
		case "/api/ra/devices/hw/certificates/00:ab":
			if body["certificate_pem"] != "public-pem" || body["revoked"] != any(true) || len(body) != 2 {
				t.Errorf("publication=%v", body)
			}
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	client, err := management.New(srv.URL, "secret", "https://id.example")
	if err != nil {
		t.Fatal(err)
	}
	d, err := client.Register(t.Context(), domain.Device{ID: "hw", OwnerSubject: "alice", Platform: domain.PlatformLinux})
	if err != nil || d.CN != "device-stable" || !d.OwnerEnabled {
		t.Fatalf("assignment=%+v %v", d, err)
	}
	if err := client.Publish(t.Context(), domain.Certificate{Serial: "00:ab", DeviceID: "hw", ManagementPEM: []byte("public-pem"), Status: domain.CertRevoked}); err != nil {
		t.Fatal(err)
	}
	if err := client.UpdateProfile(t.Context(), domain.Identity{Subject: "alice", DisplayName: "Alice", Username: "asmith", Email: "alice@example.com", EmailVerified: true, Groups: []string{"never-forward"}}); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("calls=%d", calls)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/stolen", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := management.New(srv.URL, "secret", "issuer")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Publish(t.Context(), domain.Certificate{}); err == nil || err.Error() != "management request returned HTTP 307" {
		t.Fatalf("err=%v", err)
	}
}

func TestRejectUnsafeConfiguration(t *testing.T) {
	for _, base := range []string{"http://management.example", "ftp://localhost", "https://user:pass@example.com", "https://example.com?token=oops", "https://"} {
		if _, err := management.New(base, "secret", "issuer"); err == nil {
			t.Errorf("accepted %s", base)
		}
	}
}
