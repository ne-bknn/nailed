package acmeapi

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-jose/go-jose/v4"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// Lifecycle endpoints (Phase 3): revokeCert (RFC 8555 §7.6) and the account
// resource — POST-as-GET and deactivation (RFC 8555 §7.3.6).

// ACME problem types specific to revocation (RFC 8555 §6.7).
func alreadyRevoked(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "alreadyRevoked", Detail: detail, status: http.StatusBadRequest}
}

func badRevocationReason(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "badRevocationReason", Detail: detail, status: http.StatusBadRequest}
}

// revokeCert accepts a JWS signed by the issuing account (kid) or by the
// certificate's own key (jwk). Success is an empty 200 (RFC 8555 §7.6).
func (h *Handler) revokeCert(w http.ResponseWriter, r *http.Request) {
	if _, p := pathTier(r); p != nil {
		h.writeProblem(w, r, p)
		return
	}
	req, p := h.parseJWS(r, false)
	if p != nil {
		h.writeProblem(w, r, p)
		return
	}
	var payload struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		h.writeProblem(w, r, malformed("cannot parse revokeCert payload"))
		return
	}
	certDER, err := base64.RawURLEncoding.DecodeString(payload.Certificate)
	if err != nil {
		h.writeProblem(w, r, malformed("certificate is not base64url"))
		return
	}
	reason := domain.ReasonUnspecified
	if payload.Reason != nil {
		reason = domain.CRLReason(*payload.Reason)
	}

	if req.account != nil {
		if p := requireTier(r, req.account); p != nil {
			h.writeProblem(w, r, p)
			return
		}
		_, err = h.Revoke.RevokeForAccount(r.Context(), *req.account, certDER, reason)
	} else {
		if p := certKeyMatches(req.jwk, certDER); p != nil {
			h.writeProblem(w, r, p)
			return
		}
		_, err = h.Revoke.RevokeByCertKey(r.Context(), certDER, reason)
	}
	if err != nil {
		h.revocationProblem(w, r, err)
		return
	}
	h.setCommonHeaders(w, r)
	w.WriteHeader(http.StatusOK)
}

// certKeyMatches checks that the JWS key is the certificate's public key,
// by RFC 7638 thumbprint — the jwk form of revokeCert proves possession of
// the certificate key and nothing else.
func certKeyMatches(jwk *jose.JSONWebKey, certDER []byte) *problem {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return malformed("certificate cannot be parsed")
	}
	want, err := (&jose.JSONWebKey{Key: cert.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		return malformed("certificate public key is not representable as a JWK")
	}
	got, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil || !bytes.Equal(got, want) {
		return unauthorized("JWS key is not the certificate's public key")
	}
	return nil
}

// revocationProblem maps RevocationService errors onto ACME problems.
// Unknown and foreign certificates both read as unauthorized so the endpoint
// is no oracle for which certificates exist.
func (h *Handler) revocationProblem(w http.ResponseWriter, r *http.Request, err error) {
	var nf port.NotFoundError
	switch {
	case errors.Is(err, service.ErrAlreadyRevoked):
		h.writeProblem(w, r, alreadyRevoked("certificate is already revoked"))
	case errors.Is(err, service.ErrBadReason):
		h.writeProblem(w, r, badRevocationReason("revocation reason is not allowed"))
	case errors.Is(err, service.ErrBadCertificate):
		h.writeProblem(w, r, malformed(err.Error()))
	case errors.Is(err, service.ErrNotOwner), errors.As(err, &nf):
		h.writeProblem(w, r, unauthorized("certificate is not revocable by this key"))
	default:
		h.internal(w, r, err)
	}
}

// account serves the account resource: POST-as-GET returns it (RFC 8555
// §7.3.3 shape), {"status":"deactivated"} deactivates it (§7.3.6). Only the
// account itself may touch its URL.
func (h *Handler) account(w http.ResponseWriter, r *http.Request) {
	req, ok := h.kidRequest(w, r)
	if !ok {
		return
	}
	acc := *req.account
	if acc.ID != r.PathValue("id") {
		h.writeProblem(w, r, unauthorized("kid does not match the account URL"))
		return
	}
	if req.postAsGet {
		h.writeJSON(w, r, http.StatusOK, accountDTO(acc))
		return
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		h.writeProblem(w, r, malformed("cannot parse account payload"))
		return
	}
	switch payload.Status {
	case "":
		// Contact updates carry nothing this RA uses; accept as a no-op.
	case string(domain.AccountDeactivated):
		updated, err := h.ACME.Deactivate(r.Context(), acc)
		if err != nil {
			h.internal(w, r, err)
			return
		}
		acc = updated
	default:
		h.writeProblem(w, r, malformed("status may only be set to \"deactivated\""))
		return
	}
	h.writeJSON(w, r, http.StatusOK, accountDTO(acc))
}

func accountDTO(acc domain.Account) map[string]any {
	return map[string]any{fieldStatus: string(acc.Status)}
}
