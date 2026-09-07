package enroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hegel.dev/go/hegel"
)

// fakePortal serves the two registration endpoints of docs/ATTESTATION.md §3
// and checks the request JSON field by field.
type fakePortal struct {
	srv     *httptest.Server
	token   string
	regID   string
	blob    []byte
	secret  []byte
	expires time.Time
	// activateErr, when set, is the error code returned at activate.
	activateErr string
	seen        struct {
		platform string
		ekCert   []byte
		akPub    []byte
		secret   []byte
	}
}

func newFakePortal(tb testing.TB) *fakePortal {
	tb.Helper()
	p := &fakePortal{
		token:   "id-token",
		regID:   "reg-42",
		blob:    []byte{0, 4, 1, 2, 3, 4},
		secret:  []byte{0, 2, 9, 9},
		expires: time.Date(2026, 9, 7, 12, 5, 0, 0, time.UTC),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /portal/devices/tpm/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+p.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			Platform string `json:"platform"`
			EKCert   string `json:"ek_cert"`
			AKPub    string `json:"ak_pub"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.ContainsAny(body.EKCert+body.AKPub, "=+/") {
			http.Error(w, "not base64url without padding", http.StatusBadRequest)
			return
		}
		p.seen.platform = body.Platform
		p.seen.ekCert, _ = base64.RawURLEncoding.DecodeString(body.EKCert)
		p.seen.akPub, _ = base64.RawURLEncoding.DecodeString(body.AKPub)
		if body.Platform == "" || len(p.seen.ekCert) == 0 || len(p.seen.akPub) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "malformed"})
			return
		}
		if bytes.Equal(p.seen.ekCert, []byte("untrusted")) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "untrusted_ek"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"registration_id":  p.regID,
			"credential_blob":  base64.RawURLEncoding.EncodeToString(p.blob),
			"encrypted_secret": base64.RawURLEncoding.EncodeToString(p.secret),
			"expires":          p.expires.Format(time.RFC3339),
		})
	})
	mux.HandleFunc("POST /portal/devices/tpm/register/{id}/activate", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+p.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.PathValue("id") != p.regID {
			w.WriteHeader(http.StatusGone)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "expired"})
			return
		}
		var body struct {
			Secret string `json:"secret"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.ContainsAny(body.Secret, "=+/") {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		p.seen.secret, _ = base64.RawURLEncoding.DecodeString(body.Secret)
		if p.activateErr != "" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": p.activateErr})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"device_id":       "dev-1",
			"hardware_module": "abc/1.3.6.1.4.1.64266.2.1",
		})
	})
	p.srv = httptest.NewServer(mux)
	tb.Cleanup(p.srv.Close)
	return p
}

func TestRegisterAndActivateTPM(t *testing.T) {
	ctx := context.Background()
	p := newFakePortal(t)
	hegel.Test(t, func(ht *hegel.T) {
		req := RegisterRequest{
			Platform: hegel.Draw(ht, hegel.SampledFrom([]string{"linux", "windows"})),
			EKCert:   hegel.Draw(ht, hegel.Binary(1, 600)),
			AKPub:    hegel.Draw(ht, hegel.Binary(1, 120)),
		}
		ht.Assume(!bytes.Equal(req.EKCert, []byte("untrusted")))
		reg, err := RegisterTPM(ctx, p.srv.Client(), p.srv.URL, p.token, req)
		if err != nil {
			ht.Fatalf("RegisterTPM: %v", err)
		}
		if p.seen.platform != req.Platform || !bytes.Equal(p.seen.ekCert, req.EKCert) || !bytes.Equal(p.seen.akPub, req.AKPub) {
			ht.Fatalf("server saw %+v", p.seen)
		}
		if reg.RegistrationID != p.regID || !bytes.Equal(reg.CredentialBlob, p.blob) ||
			!bytes.Equal(reg.EncryptedSecret, p.secret) || !reg.Expires.Equal(p.expires) {
			ht.Fatalf("reg = %+v", reg)
		}
		secret := hegel.Draw(ht, hegel.Binary(1, 32))
		act, err := ActivateTPM(ctx, p.srv.Client(), p.srv.URL, p.token, reg.RegistrationID, secret)
		if err != nil {
			ht.Fatalf("ActivateTPM: %v", err)
		}
		if !bytes.Equal(p.seen.secret, secret) {
			ht.Fatalf("server saw secret %x, want %x", p.seen.secret, secret)
		}
		if act.DeviceID != "dev-1" || act.HardwareModule != "abc/1.3.6.1.4.1.64266.2.1" {
			ht.Fatalf("act = %+v", act)
		}
	})
}

func TestRegisterTPMErrors(t *testing.T) {
	ctx := context.Background()
	p := newFakePortal(t)
	good := RegisterRequest{Platform: "linux", EKCert: []byte{1}, AKPub: []byte{2}}

	if _, err := RegisterTPM(ctx, p.srv.Client(), p.srv.URL, "wrong", good); err == nil {
		t.Fatal("bad token accepted")
	}
	if _, err := RegisterTPM(ctx, p.srv.Client(), p.srv.URL, p.token, RegisterRequest{Platform: "linux"}); err == nil {
		t.Fatal("empty request accepted")
	}

	var pe *PortalError
	_, err := RegisterTPM(ctx, p.srv.Client(), p.srv.URL, p.token,
		RegisterRequest{Platform: "linux", EKCert: []byte("untrusted"), AKPub: []byte{2}})
	if !errors.As(err, &pe) || pe.Status != http.StatusForbidden || pe.Code != "untrusted_ek" {
		t.Fatalf("err = %v, want untrusted_ek PortalError", err)
	}

	p.activateErr = "activation_failed"
	_, err = ActivateTPM(ctx, p.srv.Client(), p.srv.URL, p.token, p.regID, []byte{1})
	if !errors.As(err, &pe) || pe.Code != "activation_failed" {
		t.Fatalf("err = %v, want activation_failed", err)
	}
	_, err = ActivateTPM(ctx, p.srv.Client(), p.srv.URL, p.token, "stale", []byte{1})
	if !errors.As(err, &pe) || pe.Status != http.StatusGone {
		t.Fatalf("err = %v, want 410", err)
	}
	if _, err := ActivateTPM(ctx, p.srv.Client(), p.srv.URL, p.token, "", nil); err == nil {
		t.Fatal("empty activate accepted")
	}
}
