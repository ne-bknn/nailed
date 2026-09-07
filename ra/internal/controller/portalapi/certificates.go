package portalapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// Lifecycle endpoints (Phase 3, docs/ATTESTATION.md §5): "my certificates",
// self-revoke by serial, revoke by device. All Bearer-authenticated with an
// OIDC ID token; every decision is keyed on the token subject.

// maxRevokeBody bounds the {reason} payload.
const maxRevokeBody = 1024

// certificateDTO is one "my certificates" row.
type certificateDTO struct {
	Serial           string     `json:"serial"`
	Subject          string     `json:"subject"`
	Tier             string     `json:"tier"`
	PolicyOID        string     `json:"policy_oid"`
	NotBefore        *time.Time `json:"not_before"`
	NotAfter         time.Time  `json:"not_after"`
	IssuedAt         time.Time  `json:"issued_at"`
	Status           string     `json:"status"`
	RevokedAt        *time.Time `json:"revoked_at"`
	RevocationReason string     `json:"revocation_reason,omitempty"`
	DeviceID         string     `json:"device_id"`
	ARICertID        string     `json:"ari_cert_id"`
}

func toCertificateDTO(c *domain.Certificate) certificateDTO {
	dto := certificateDTO{
		Serial:           c.Serial,
		Subject:          c.Subject,
		Tier:             string(c.Tier),
		PolicyOID:        c.PolicyOID,
		NotAfter:         c.NotAfter,
		IssuedAt:         c.IssuedAt,
		Status:           string(c.Status),
		RevokedAt:        c.RevokedAt,
		DeviceID:         c.DeviceID,
		ARICertID:        c.ARICertID,
		RevocationReason: c.RevocationReason,
	}
	if !c.NotBefore.IsZero() {
		nb := c.NotBefore
		dto.NotBefore = &nb
	}
	return dto
}

// bearerIdentity authenticates the request; on failure the error response is
// already written and ok is false.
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

// listCertificates is GET /portal/certificates: the caller's own rows.
func (h *Handler) listCertificates(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.bearerIdentity(w, r)
	if !ok {
		return
	}
	certs, err := h.Certificates.ForSubject(r.Context(), identity.Subject)
	if err != nil {
		slog.ErrorContext(r.Context(), "portal: list certificates", "err", err)
		httpError(w, http.StatusInternalServerError, "cannot list certificates")
		return
	}
	out := make([]certificateDTO, 0, len(certs))
	for i := range certs {
		out = append(out, toCertificateDTO(&certs[i]))
	}
	writeJSON(w, r, http.StatusOK, out)
}

// revokeReason reads the optional {reason} body; absent means unspecified.
func revokeReason(w http.ResponseWriter, r *http.Request) (domain.CRLReason, bool) {
	var payload struct {
		Reason *int `json:"reason"`
	}
	body := http.MaxBytesReader(w, r.Body, maxRevokeBody)
	if err := json.NewDecoder(body).Decode(&payload); err != nil && !errors.Is(err, io.EOF) {
		httpError(w, http.StatusBadRequest, "cannot parse request")
		return 0, false
	}
	if payload.Reason == nil {
		return domain.ReasonUnspecified, true
	}
	return domain.CRLReason(*payload.Reason), true
}

// revokeCertificate is POST /portal/certificates/{serial}/revoke: own
// subject only.
func (h *Handler) revokeCertificate(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.bearerIdentity(w, r)
	if !ok {
		return
	}
	reason, ok := revokeReason(w, r)
	if !ok {
		return
	}
	cert, err := h.Revoke.RevokeBySubject(r.Context(), identity.Subject, r.PathValue("serial"), reason)
	if err != nil {
		revocationError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, toCertificateDTO(&cert))
}

// revokeDevice is POST /portal/devices/{id}/revoke: owner only; answers
// with the serials it revoked.
func (h *Handler) revokeDevice(w http.ResponseWriter, r *http.Request) {
	identity, ok := h.bearerIdentity(w, r)
	if !ok {
		return
	}
	reason, ok := revokeReason(w, r)
	if !ok {
		return
	}
	serials, err := h.Revoke.RevokeDevice(r.Context(), r.PathValue("id"), identity.Subject, reason)
	if err != nil {
		revocationError(w, r, err)
		return
	}
	if serials == nil {
		serials = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string][]string{"revoked": serials})
}

// revocationError maps RevocationService errors to HTTP statuses.
func revocationError(w http.ResponseWriter, r *http.Request, err error) {
	var nf port.NotFoundError
	switch {
	case errors.Is(err, service.ErrNotOwner):
		httpError(w, http.StatusForbidden, "not the owner")
	case errors.As(err, &nf):
		httpError(w, http.StatusNotFound, nf.Error())
	case errors.Is(err, service.ErrAlreadyRevoked):
		httpError(w, http.StatusConflict, "already revoked")
	case errors.Is(err, service.ErrBadReason):
		httpError(w, http.StatusBadRequest, "revocation reason not allowed")
	default:
		slog.ErrorContext(r.Context(), "portal: revoke", "path", r.URL.Path, "err", err)
		httpError(w, http.StatusInternalServerError, "revocation failed")
	}
}

// writeJSON sends body with the given status; a failure after the status
// line is out is only logged.
func writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.ErrorContext(r.Context(), "portal: write response", "path", r.URL.Path, "err", err)
	}
}
