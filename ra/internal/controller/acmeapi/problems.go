// Package acmeapi is the ACME controller (PLAN.md §4): RFC 8555 endpoints
// with the device-attest-01 challenge, JWS in / JSON out, per-tier directory
// prefix. Thin — every decision lives in the services.
package acmeapi

import (
	"encoding/json"
	"net/http"
)

// problem is an RFC 7807 problem document with an ACME error type
// (RFC 8555 §6.7).
type problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail,omitempty"`
	status int
}

func badNonce(detail string) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:badNonce", Detail: detail, status: http.StatusBadRequest}
}

func malformed(detail string) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:malformed", Detail: detail, status: http.StatusBadRequest}
}

func unauthorized(detail string) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:unauthorized", Detail: detail, status: http.StatusUnauthorized}
}

func accountDoesNotExist(detail string) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:accountDoesNotExist", Detail: detail, status: http.StatusBadRequest}
}

func externalAccountRequired(detail string) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:externalAccountRequired", Detail: detail, status: http.StatusForbidden}
}

func orderNotReady(detail string) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:orderNotReady", Detail: detail, status: http.StatusForbidden}
}

func badCSR(detail string) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:badCSR", Detail: detail, status: http.StatusBadRequest}
}

func notFound(detail string) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:malformed", Detail: detail, status: http.StatusNotFound}
}

func serverInternal() *problem {
	return &problem{Type: "urn:ietf:params:acme:error:serverInternal", status: http.StatusInternalServerError}
}

func (h *Handler) writeProblem(w http.ResponseWriter, r *http.Request, p *problem) {
	h.setCommonHeaders(w, r)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.status)
	_ = json.NewEncoder(w).Encode(p)
}

func (h *Handler) writeJSON(w http.ResponseWriter, r *http.Request, status int, body interface{}) {
	h.setCommonHeaders(w, r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
