// Package portalapi is the self-service portal API (PLAN.md §4): after OIDC,
// a client exchanges its ID token for a single-use EAB credential and the
// matching ACME directory URL. "My certificates" and self-revoke land in
// Phase 3.
package portalapi

import (
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// Handler serves the portal routes. It is the only surface that sees ID
// tokens; ACME never does.
type Handler struct {
	ControlURL, GatewayID, RAID string
	Verifier                    port.IdentityVerifier
	Binding                     *service.AccountBinding
	ExternalURL                 string
	// OIDCIssuer/OIDCClientID are served at /portal/config so agents can
	// bootstrap the login flow from the RA URL alone.
	OIDCIssuer   string
	OIDCClientID string
	// Certificates and Revoke back "my certificates" and the revoke routes
	// (Phase 3, certificates.go).
	Certificates *service.Certificates
	Revoke       *service.Revocation
	// Registration is the privacy CA behind /portal/devices/tpm (devices.go).
	Registration *service.TPMRegistration
}

// Register mounts the portal routes.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /portal/config", h.config)
	mux.HandleFunc("POST /portal/eab", h.mintEAB)
	if h.ControlURL == "" {
		mux.HandleFunc("GET /portal/certificates", h.listCertificates)
		mux.HandleFunc("POST /portal/certificates/{serial}/revoke", h.revokeCertificate)
		mux.HandleFunc("POST /portal/devices/{id}/revoke", h.revokeDevice)
	}
	mux.HandleFunc("POST /portal/devices/tpm/register", h.registerTPM)
	mux.HandleFunc("POST /portal/devices/tpm/register/{id}/activate", h.activateTPM)
}

// config tells agents where to log in. Public by design — it carries only
// what any relying-party client of the IdP already knows.
func (h *Handler) config(w http.ResponseWriter, r *http.Request) {
	if h.ControlURL != "" {
		writeJSON(w, r, map[string]string{"control_url": h.ControlURL, "gateway_id": h.GatewayID, "ra_id": h.RAID})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{
		"issuer":    h.OIDCIssuer,
		"client_id": h.OIDCClientID,
	}); err != nil {
		slog.ErrorContext(r.Context(), "portal: write config", "err", err)
	}
}

// mintEAB exchanges a Bearer ID token for an EAB credential (PLAN.md §8
// step 2). The HMAC key crosses the wire exactly once, here.
func (h *Handler) mintEAB(w http.ResponseWriter, r *http.Request) {
	rawToken, ok := strings.CutPrefix(r.Header.Get("Authorization"), h.tokenPrefix())
	if !ok || rawToken == "" {
		httpError(w, http.StatusUnauthorized, "missing bearer token")
		return
	}
	identity, err := h.Verifier.Verify(r.Context(), rawToken)
	if err != nil {
		slog.InfoContext(r.Context(), "portal: id token rejected", "err", err)
		httpError(w, http.StatusUnauthorized, "invalid id token")
		return
	}

	var payload struct {
		Tier string `json:"tier"`
	}
	if err = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&payload); err != nil {
		httpError(w, http.StatusBadRequest, "cannot parse request")
		return
	}
	tier := domain.Tier(payload.Tier)
	if !tier.Valid() {
		httpError(w, http.StatusBadRequest, "unknown tier")
		return
	}
	// Tier 2 additionally requires a proofed device; gating lands in Phase 4.
	if tier == domain.Tier2 {
		httpError(w, http.StatusForbidden, "tier2 enrollment is not open yet")
		return
	}

	cred, err := h.Binding.MintEAB(r.Context(), identity, tier)
	if err != nil {
		slog.ErrorContext(r.Context(), "portal: mint eab", "err", err)
		httpError(w, http.StatusInternalServerError, "cannot mint credential")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err = json.NewEncoder(w).Encode(map[string]string{
		"key_id":    cred.KeyID,
		"hmac_key":  base64.RawURLEncoding.EncodeToString(cred.HMACKey),
		"directory": h.ExternalURL + "/acme/" + string(tier) + "/directory",
	}); err != nil {
		slog.ErrorContext(r.Context(), "portal: write eab", "err", err)
	}
}

// httpError writes a JSON error body. The status line is already out when
// encoding can fail, so a failure is only logged.
func httpError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": msg}); err != nil {
		slog.Error("portal: write error response", "status", status, "err", err)
	}
}

func (h *Handler) tokenPrefix() string {
	if h.ControlURL != "" {
		return "Enrollment "
	}
	return "Bearer "
}
