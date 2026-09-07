// Package crlapi is the CRL distribution point controller (PLAN.md §2, §4):
// plain HTTP, unauthenticated, serving the CRLService cache. It sits on the
// public listener so relying parties reach it without touching OpenBao.
package crlapi

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/service"
)

// Handler serves the cached CRL at /crl and /crl.der.
type Handler struct {
	CRL *service.CRL
	// MaxAge caps Cache-Control; normally the refresh interval, since a
	// revocation becomes visible no later than that.
	MaxAge time.Duration
	Now    func() time.Time
}

// retryAfterNoCRL is the hint while no CRL has been loaded yet (startup
// before the first CA round trip).
const retryAfterNoCRL = 30 * time.Second

// Register mounts the CRL routes.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /crl", h.serve)
	mux.HandleFunc("GET /crl.der", h.serve)
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request) {
	der, thisUpdate, ok := h.CRL.Current()
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfterNoCRL.Seconds())))
		http.Error(w, "no CRL loaded yet", http.StatusServiceUnavailable)
		return
	}
	sum := sha256.Sum256(der)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", thisUpdate.UTC().Format(http.TimeFormat))
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(h.maxAge().Seconds())))
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Content-Length", strconv.Itoa(len(der)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

// maxAge is min(MaxAge, nextUpdate − now), never negative: a cached copy
// must not outlive the CRL it holds.
func (h *Handler) maxAge() time.Duration {
	age := h.MaxAge
	if age <= 0 {
		age = service.DefaultCRLRefresh
	}
	if next := h.CRL.NextUpdate(); !next.IsZero() {
		age = min(age, next.Sub(h.now()))
	}
	return max(age, 0)
}

func (h *Handler) now() time.Time {
	if h.Now == nil {
		return time.Now()
	}
	return h.Now()
}
