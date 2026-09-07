package acmeapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/ari"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// renewalInfo is ACME Renewal Information (RFC 9773 §4.2): an
// unauthenticated GET keyed by the certificate identifier. No nonce or
// JWS is involved, so the response is written directly rather than through
// the ACME envelope helpers.
func (h *Handler) renewalInfo(w http.ResponseWriter, r *http.Request) {
	if _, p := pathTier(r); p != nil {
		h.writeProblem(w, r, p)
		return
	}
	certID := r.PathValue("certid")
	if _, _, err := ari.Parse(certID); err != nil {
		h.writeProblem(w, r, malformed("certificate identifier is not base64url(AKI).base64url(serial)"))
		return
	}
	window, err := h.ARI.Window(r.Context(), certID)
	if err != nil {
		var nf port.NotFoundError
		if errors.As(err, &nf) {
			h.writeProblem(w, r, notFound("unknown certificate"))
			return
		}
		h.internal(w, r, err)
		return
	}

	body := map[string]any{
		"suggestedWindow": map[string]string{
			"start": window.Start.UTC().Format(time.RFC3339),
			"end":   window.End.UTC().Format(time.RFC3339),
		},
	}
	if h.ARIExplanationURL != "" {
		body["explanationURL"] = h.ARIExplanationURL
	}
	retryAfter := strconv.Itoa(int(window.RetryAfter.Seconds()))
	w.Header().Set("Retry-After", retryAfter)
	w.Header().Set("Cache-Control", "max-age="+retryAfter)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.ErrorContext(r.Context(), "acme: write renewal info", "err", err)
	}
}
