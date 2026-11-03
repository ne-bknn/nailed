// Package acmeapi is the ACME controller (PLAN.md §4): RFC 8555 endpoints
// with the device-attest-01 challenge, JWS in / JSON out, per-tier directory
// prefix. Thin — every decision lives in the services.
package acmeapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// acmeErrorPrefix is the URN namespace of ACME error types (RFC 8555 §6.7).
const acmeErrorPrefix = "urn:ietf:params:acme:error:"

// problem is an RFC 7807 problem document with an ACME error type
// (RFC 8555 §6.7).
type problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail,omitempty"`
	status int
}

func badNonce(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "badNonce", Detail: detail, status: http.StatusBadRequest}
}

func malformed(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "malformed", Detail: detail, status: http.StatusBadRequest}
}

func unauthorized(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "unauthorized", Detail: detail, status: http.StatusUnauthorized}
}

func accountDoesNotExist(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "accountDoesNotExist", Detail: detail, status: http.StatusBadRequest}
}

func externalAccountRequired(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "externalAccountRequired", Detail: detail, status: http.StatusForbidden}
}

func orderNotReady(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "orderNotReady", Detail: detail, status: http.StatusForbidden}
}

func userActionRequired(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "userActionRequired", Detail: detail, status: http.StatusForbidden}
}

func badCSR(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "badCSR", Detail: detail, status: http.StatusBadRequest}
}

// badAttestationStatement is draft-ietf-acme-device-attest §5 / §9.3: the
// attestation failed a verification step; detail says which.
func badAttestationStatement(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "badAttestationStatement", Detail: detail, status: http.StatusBadRequest}
}

func notFound(detail string) *problem {
	return &problem{Type: acmeErrorPrefix + "malformed", Detail: detail, status: http.StatusNotFound}
}

func serverInternal() *problem {
	return &problem{Type: acmeErrorPrefix + "serverInternal", status: http.StatusInternalServerError}
}

// writeProblem sends p. The status line is already out when encoding can
// fail, so a failure is only logged.
func (h *Handler) writeProblem(w http.ResponseWriter, r *http.Request, p *problem) {
	h.setCommonHeaders(w, r)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.status)
	if err := json.NewEncoder(w).Encode(p); err != nil {
		slog.ErrorContext(r.Context(), "acme: write problem", "path", r.URL.Path, "err", err)
	}
}

// writeJSON sends body with the given status; see writeProblem on failures.
func (h *Handler) writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	h.setCommonHeaders(w, r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.ErrorContext(r.Context(), "acme: write response", "path", r.URL.Path, "err", err)
	}
}
