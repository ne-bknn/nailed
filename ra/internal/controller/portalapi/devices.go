package portalapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// TPM device registration (docs/ATTESTATION.md §3): the RA as privacy CA.
// Both endpoints carry a Bearer ID token like /portal/eab; the device is
// bound to the token's subject.

// maxRegisterBody bounds a registration request: an EK certificate is a
// couple of KB, an AK public area a few hundred bytes.
const maxRegisterBody = 64 << 10

// registerTPM handles POST /portal/devices/tpm/register.
func (h *Handler) registerTPM(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.bearerIdentity(w, r)
	if !ok {
		return
	}
	var payload struct {
		Platform string `json:"platform"`
		EKCert   string `json:"ek_cert"`
		AKPub    string `json:"ak_pub"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRegisterBody)).Decode(&payload); err != nil {
		httpError(w, http.StatusBadRequest, "cannot parse request")
		return
	}
	ekCert, err := base64.RawURLEncoding.DecodeString(payload.EKCert)
	if err != nil || len(ekCert) == 0 {
		httpError(w, http.StatusBadRequest, "ek_cert is not base64url")
		return
	}
	akPub, err := base64.RawURLEncoding.DecodeString(payload.AKPub)
	if err != nil || len(akPub) == 0 {
		httpError(w, http.StatusBadRequest, "ak_pub is not base64url")
		return
	}

	reg, err := h.Registration.Register(r.Context(), identity, domain.Platform(payload.Platform), ekCert, akPub)
	if err != nil {
		h.registrationError(w, r, err)
		return
	}
	writeJSON(w, r, map[string]string{
		"registration_id":  reg.ID,
		"credential_blob":  base64.RawURLEncoding.EncodeToString(reg.CredentialBlob),
		"encrypted_secret": base64.RawURLEncoding.EncodeToString(reg.EncryptedSecret),
		"expires":          reg.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// activateTPM handles POST /portal/devices/tpm/register/{id}/activate.
func (h *Handler) activateTPM(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.bearerIdentity(w, r)
	if !ok {
		return
	}
	var payload struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&payload); err != nil {
		httpError(w, http.StatusBadRequest, "cannot parse request")
		return
	}
	secret, err := base64.RawURLEncoding.DecodeString(payload.Secret)
	if err != nil || len(secret) == 0 {
		httpError(w, http.StatusBadRequest, "secret is not base64url")
		return
	}

	dev, err := h.Registration.Activate(r.Context(), identity, r.PathValue("id"), secret)
	if err != nil {
		h.registrationError(w, r, err)
		return
	}
	writeJSON(w, r, map[string]string{
		"device_id":       dev.ID,
		"hardware_module": attobj.TPMIdentifier(dev.AKPub).String(),
	})
}

// registrationError maps service errors to the §3 status codes.
func (*Handler) registrationError(w http.ResponseWriter, r *http.Request, err error) {
	var notFound port.NotFoundError
	switch {
	case errors.Is(err, service.ErrBadRegistration):
		httpError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, service.ErrUntrustedEK):
		slog.InfoContext(r.Context(), "portal: untrusted ek", "err", err)
		httpError(w, http.StatusForbidden, "untrusted_ek")
	case errors.Is(err, service.ErrActivationFailed):
		slog.InfoContext(r.Context(), "portal: activation failed", "err", err)
		httpError(w, http.StatusForbidden, "activation_failed")
	case errors.Is(err, service.ErrRegistrationExpired):
		httpError(w, http.StatusGone, "registration expired")
	case errors.As(err, &notFound):
		httpError(w, http.StatusNotFound, "unknown registration")
	default:
		slog.ErrorContext(r.Context(), "portal: device registration", "path", r.URL.Path, "err", err)
		httpError(w, http.StatusInternalServerError, "registration failed")
	}
}

// bearerIdentity verifies the Bearer ID token; on failure the 401 is
// written and ok is false.
func (h *Handler) bearerIdentity(w http.ResponseWriter, r *http.Request) (domain.Identity, bool) {
	rawToken, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || rawToken == "" {
		httpError(w, http.StatusUnauthorized, "missing bearer token")
		return domain.Identity{}, false
	}
	identity, err := h.Verifier.Verify(r.Context(), rawToken)
	if err != nil {
		slog.InfoContext(r.Context(), "portal: id token rejected", "err", err)
		httpError(w, http.StatusUnauthorized, "invalid id token")
		return domain.Identity{}, false
	}
	return identity, true
}

// writeJSON sends a 200 JSON body that must not be cached.
func writeJSON(w http.ResponseWriter, r *http.Request, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.ErrorContext(r.Context(), "portal: write response", "path", r.URL.Path, "err", err)
	}
}
