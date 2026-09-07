package crlapi_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/controller/crlapi"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// crlOnlyCA is a port.CAGateway that only answers CRL.
type crlOnlyCA struct{ der []byte }

func (crlOnlyCA) Sign(context.Context, port.SignRequest) (port.IssuedCert, error) {
	return port.IssuedCert{}, errors.New("unsupported")
}

func (crlOnlyCA) Certificate(context.Context, string) ([]byte, error) {
	return nil, errors.New("unsupported")
}

func (crlOnlyCA) CAChain(context.Context) ([]byte, error) { return nil, errors.New("unsupported") }

func (crlOnlyCA) Revoke(context.Context, string) (time.Time, error) {
	return time.Time{}, errors.New("unsupported")
}
func (c crlOnlyCA) CRL(context.Context) ([]byte, error) { return c.der, nil }

func makeCRL(t *testing.T, thisUpdate, nextUpdate time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "crl test CA"},
		NotBefore: thisUpdate.Add(-time.Hour), NotAfter: nextUpdate.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
		SubjectKeyId: []byte{1},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: thisUpdate, NextUpdate: nextUpdate,
	}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestHandler(t *testing.T) {
	now := time.Date(2026, 9, 7, 12, 0, 0, 0, time.UTC)
	thisUpdate := now.Add(-time.Minute)
	der := makeCRL(t, thisUpdate, now.Add(5*time.Minute))
	svc := &service.CRL{CA: crlOnlyCA{der: der}, Now: func() time.Time { return now }}
	mux := http.NewServeMux()
	(&crlapi.Handler{CRL: svc, MaxAge: 10 * time.Minute, Now: func() time.Time { return now }}).Register(mux)

	get := func(path string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, http.NoBody)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	t.Run("503 before the first load", func(t *testing.T) {
		rec := get("/crl", nil)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("status %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
		}
	})

	if err := svc.RefreshNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	wantETag := `"` + hex.EncodeToString(sum[:]) + `"`

	for _, path := range []string{"/crl", "/crl.der"} {
		t.Run(path, func(t *testing.T) {
			rec := get(path, nil)
			if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), der) {
				t.Fatalf("status %d, body %d bytes", rec.Code, rec.Body.Len())
			}
			h := rec.Header()
			if h.Get("Content-Type") != "application/pkix-crl" {
				t.Errorf("Content-Type = %q", h.Get("Content-Type"))
			}
			if h.Get("ETag") != wantETag {
				t.Errorf("ETag = %q, want %q", h.Get("ETag"), wantETag)
			}
			if h.Get("Last-Modified") != thisUpdate.Format(http.TimeFormat) {
				t.Errorf("Last-Modified = %q, want %q", h.Get("Last-Modified"), thisUpdate.Format(http.TimeFormat))
			}
			// nextUpdate − now = 5m < MaxAge 10m.
			if h.Get("Cache-Control") != "public, max-age=300" {
				t.Errorf("Cache-Control = %q, want max-age=300", h.Get("Cache-Control"))
			}
		})
	}

	t.Run("If-None-Match", func(t *testing.T) {
		rec := get("/crl", map[string]string{"If-None-Match": wantETag})
		if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Fatalf("status %d, body %d bytes, want 304 empty", rec.Code, rec.Body.Len())
		}
	})

	t.Run("max-age never negative past nextUpdate", func(t *testing.T) {
		late := now.Add(time.Hour)
		mux := http.NewServeMux()
		(&crlapi.Handler{CRL: svc, MaxAge: 10 * time.Minute, Now: func() time.Time { return late }}).Register(mux)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/crl", http.NoBody))
		if rec.Header().Get("Cache-Control") != "public, max-age=0" {
			t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
		}
	})
}
