package acmeapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// Handler serves the per-tier ACME API. ExternalURL is the public base URL
// (no trailing slash) every JWS "url" header is checked against.
type Handler struct {
	ACME        *service.ACME
	Binding     *service.AccountBinding
	Enroll      *service.Enrollment
	CA          port.CAGateway
	ExternalURL string
	// Revoke and ARI back revokeCert and renewalInfo (Phase 3, revoke.go /
	// ari.go); ARIExplanationURL is the optional RFC 9773 explanationURL.
	Revoke            *service.Revocation
	ARI               *service.RenewalInfo
	ARIExplanationURL string
}

// Register mounts the ACME routes.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /acme/{tier}/directory", h.directory)
	mux.HandleFunc("GET /acme/{tier}/new-nonce", h.newNonce)
	mux.HandleFunc("POST /acme/{tier}/new-account", h.newAccount)
	mux.HandleFunc("POST /acme/{tier}/new-order", h.newOrder)
	mux.HandleFunc("POST /acme/{tier}/order/{id}", h.order)
	mux.HandleFunc("POST /acme/{tier}/order/{id}/finalize", h.finalize)
	mux.HandleFunc("POST /acme/{tier}/authz/{id}", h.authz)
	mux.HandleFunc("POST /acme/{tier}/challenge/{id}", h.challenge)
	mux.HandleFunc("POST /acme/{tier}/cert/{id}", h.certificate)
	mux.HandleFunc("POST /acme/{tier}/account/{id}", h.account)
	mux.HandleFunc("POST /acme/{tier}/revoke-cert", h.revokeCert)
	mux.HandleFunc("GET /acme/{tier}/renewal-info/{certid}", h.renewalInfo)
}

// setCommonHeaders adds the Replay-Nonce every ACME response must carry
// (RFC 8555 §6.5) and the directory index link.
func (h *Handler) setCommonHeaders(w http.ResponseWriter, r *http.Request) {
	if nonce, err := h.ACME.NewNonce(r.Context()); err == nil {
		w.Header().Set("Replay-Nonce", nonce)
	} else {
		slog.ErrorContext(r.Context(), "issue nonce", "err", err)
	}
	w.Header().Set("Link", `<`+h.url(r, "directory")+`>;rel="index"`)
	w.Header().Set("Cache-Control", "no-store")
}

// url builds an absolute URL under the request's tier prefix.
func (h *Handler) url(r *http.Request, parts ...string) string {
	base := h.ExternalURL + "/acme/" + r.PathValue("tier")
	if len(parts) == 0 {
		return base
	}
	return base + "/" + strings.Join(parts, "/")
}

// pathTier validates the {tier} path element.
func pathTier(r *http.Request) (domain.Tier, *problem) {
	t := domain.Tier(r.PathValue("tier"))
	if !t.Valid() {
		return "", notFound("unknown tier")
	}
	return t, nil
}

// requireTier rejects kid-authenticated requests whose account is bound to a
// different tier than the directory they arrived through.
func requireTier(r *http.Request, acc *domain.Account) *problem {
	tier, p := pathTier(r)
	if p != nil {
		return p
	}
	if acc.Tier != tier {
		return unauthorized("account is bound to a different tier")
	}
	return nil
}

// kidRequest is the prologue of every endpoint after newAccount: a
// kid-authenticated JWS whose account is bound to the directory tier. On
// failure the problem is already written and ok is false.
func (h *Handler) kidRequest(w http.ResponseWriter, r *http.Request) (*jwsRequest, bool) {
	req, p := h.parseJWS(r, true)
	if p == nil {
		p = requireTier(r, req.account)
	}
	if p != nil {
		h.writeProblem(w, r, p)
		return nil, false
	}
	return req, true
}

// fieldStatus is the JSON member every ACME resource representation carries.
const fieldStatus = "status"

func (h *Handler) directory(w http.ResponseWriter, r *http.Request) {
	if _, p := pathTier(r); p != nil {
		h.writeProblem(w, r, p)
		return
	}
	h.writeJSON(w, r, http.StatusOK, map[string]any{
		"newNonce":    h.url(r, "new-nonce"),
		"newAccount":  h.url(r, "new-account"),
		"newOrder":    h.url(r, "new-order"),
		"revokeCert":  h.url(r, "revoke-cert"),
		"renewalInfo": h.url(r, "renewal-info"),
		"meta": map[string]any{
			"externalAccountRequired": true,
		},
	})
}

func (h *Handler) newNonce(w http.ResponseWriter, r *http.Request) {
	if _, p := pathTier(r); p != nil {
		h.writeProblem(w, r, p)
		return
	}
	h.setCommonHeaders(w, r)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) newAccount(w http.ResponseWriter, r *http.Request) {
	tier, p := pathTier(r)
	if p != nil {
		h.writeProblem(w, r, p)
		return
	}
	req, p := h.parseJWS(r, false)
	if p != nil {
		h.writeProblem(w, r, p)
		return
	}
	if req.jwk == nil {
		h.writeProblem(w, r, malformed("newAccount requires jwk authentication"))
		return
	}
	var payload struct {
		Contact                []string        `json:"contact"`
		TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		h.writeProblem(w, r, malformed("cannot parse newAccount payload"))
		return
	}
	if len(payload.ExternalAccountBinding) == 0 {
		h.writeProblem(w, r, externalAccountRequired("this CA requires an external account binding"))
		return
	}

	acc, created, err := h.Binding.BindAccount(
		r.Context(), *req.jwk, payload.ExternalAccountBinding, h.ExternalURL+r.URL.Path)
	if err != nil {
		if errors.Is(err, port.ErrEnrollmentDenied) {
			h.writeProblem(w, r, userActionRequired(err.Error()))
			return
		}
		if errors.Is(err, service.ErrEABInvalid) {
			h.writeProblem(w, r, unauthorized(err.Error()))
			return
		}
		h.internal(w, r, err)
		return
	}
	if acc.Tier != tier {
		h.writeProblem(w, r, unauthorized("external account binding is scoped to a different tier"))
		return
	}

	w.Header().Set("Location", h.url(r, "account", acc.ID))
	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	h.writeJSON(w, r, status, map[string]any{
		fieldStatus: string(acc.Status),
		"contact":   payload.Contact,
	})
}

func (h *Handler) newOrder(w http.ResponseWriter, r *http.Request) {
	req, ok := h.kidRequest(w, r)
	if !ok {
		return
	}
	var payload struct {
		Identifiers []identifierDTO `json:"identifiers"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		h.writeProblem(w, r, malformed("cannot parse newOrder payload"))
		return
	}
	identifiers := make([]domain.Identifier, 0, len(payload.Identifiers))
	for _, id := range payload.Identifiers {
		identifiers = append(identifiers, domain.Identifier{Type: domain.IdentifierType(id.Type), Value: id.Value})
	}

	order, authzs, _, err := h.ACME.NewOrder(r.Context(), *req.account, identifiers)
	if err != nil {
		if errors.Is(err, port.ErrEnrollmentDenied) {
			h.writeProblem(w, r, userActionRequired(err.Error()))
			return
		}
		if errors.Is(err, service.ErrBadIdentifiers) {
			h.writeProblem(w, r, malformed(err.Error()))
			return
		}
		h.internal(w, r, err)
		return
	}
	w.Header().Set("Location", h.url(r, "order", order.ID))
	h.writeJSON(w, r, http.StatusCreated, h.orderDTO(r, order, authzs))
}

func (h *Handler) order(w http.ResponseWriter, r *http.Request) {
	req, ok := h.kidRequest(w, r)
	if !ok {
		return
	}
	order, authzs, err := h.ACME.Order(r.Context(), r.PathValue("id"), *req.account)
	if err != nil {
		h.notFoundOrInternal(w, r, err, "order")
		return
	}
	h.writeJSON(w, r, http.StatusOK, h.orderDTO(r, order, authzs))
}

func (h *Handler) authz(w http.ResponseWriter, r *http.Request) {
	req, ok := h.kidRequest(w, r)
	if !ok {
		return
	}
	authz, ch, err := h.ACME.Authz(r.Context(), r.PathValue("id"), *req.account)
	if err != nil {
		h.notFoundOrInternal(w, r, err, "authorization")
		return
	}
	h.writeJSON(w, r, http.StatusOK, h.authzDTO(r, authz, ch))
}

func (h *Handler) challenge(w http.ResponseWriter, r *http.Request) {
	req, ok := h.kidRequest(w, r)
	if !ok {
		return
	}
	ch, _, err := h.ACME.Challenge(r.Context(), r.PathValue("id"), *req.account)
	if err != nil {
		h.notFoundOrInternal(w, r, err, "challenge")
		return
	}
	if !req.postAsGet {
		// Challenge response: run validation. A rejected attestation answers
		// badAttestationStatement with the reason as detail (draft §5); the
		// challenge and authorization are already invalid.
		if ch, err = h.Enroll.ValidateChallenge(r.Context(), ch.ID, *req.account, req.payload); err != nil {
			slog.InfoContext(r.Context(), "challenge rejected", "challenge", ch.ID, "err", err)
			if errors.Is(err, service.ErrBadAttestation) {
				h.writeProblem(w, r, badAttestationStatement(err.Error()))
				return
			}
			h.internal(w, r, err)
			return
		}
	}
	h.writeJSON(w, r, http.StatusOK, h.challengeDTO(r, ch))
}

func (h *Handler) finalize(w http.ResponseWriter, r *http.Request) {
	req, ok := h.kidRequest(w, r)
	if !ok {
		return
	}
	var payload struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		h.writeProblem(w, r, malformed("cannot parse finalize payload"))
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(payload.CSR)
	if err != nil {
		h.writeProblem(w, r, badCSR("csr is not base64url"))
		return
	}

	orderID := r.PathValue("id")
	if _, err = h.Enroll.Finalize(r.Context(), orderID, *req.account, csrDER); err != nil {
		switch {
		case errors.Is(err, service.ErrVPNDisabled), errors.Is(err, port.ErrEnrollmentDenied):
			h.writeProblem(w, r, userActionRequired(err.Error()))
		case errors.Is(err, service.ErrOrderNotReady):
			h.writeProblem(w, r, orderNotReady("order is not ready for finalization"))
		case errors.Is(err, service.ErrBadCSR):
			h.writeProblem(w, r, badCSR(err.Error()))
		default:
			h.notFoundOrInternal(w, r, err, "order")
		}
		return
	}
	order, authzs, err := h.ACME.Order(r.Context(), orderID, *req.account)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	w.Header().Set("Location", h.url(r, "order", order.ID))
	h.writeJSON(w, r, http.StatusOK, h.orderDTO(r, order, authzs))
}

func (h *Handler) certificate(w http.ResponseWriter, r *http.Request) {
	req, ok := h.kidRequest(w, r)
	if !ok {
		return
	}
	order, _, err := h.ACME.Order(r.Context(), r.PathValue("id"), *req.account)
	if err != nil {
		h.notFoundOrInternal(w, r, err, "order")
		return
	}
	if order.State != domain.OrderValid || order.Serial == "" {
		h.writeProblem(w, r, orderNotReady("certificate is not issued yet"))
		return
	}
	certPEM, err := h.CA.Certificate(r.Context(), order.Serial)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	chainPEM, err := h.CA.CAChain(r.Context())
	if err != nil {
		h.internal(w, r, err)
		return
	}
	h.setCommonHeaders(w, r)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(certPEM)
	_, _ = w.Write([]byte("\n"))
	_, _ = w.Write(chainPEM)
}

func (h *Handler) internal(w http.ResponseWriter, r *http.Request, err error) {
	slog.ErrorContext(r.Context(), "acme handler", "path", r.URL.Path, "err", err)
	h.writeProblem(w, r, serverInternal())
}

func (h *Handler) notFoundOrInternal(w http.ResponseWriter, r *http.Request, err error, entity string) {
	var nf port.NotFoundError
	if errors.As(err, &nf) {
		h.writeProblem(w, r, notFound("unknown "+entity))
		return
	}
	h.internal(w, r, err)
}

// DTOs: the RFC 8555 §7.1 resource representations.

type identifierDTO struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (h *Handler) orderDTO(r *http.Request, order domain.Order, authzs []domain.Authorization) map[string]any {
	identifiers := make([]identifierDTO, 0, len(order.Identifiers))
	for _, id := range order.Identifiers {
		identifiers = append(identifiers, identifierDTO{Type: string(id.Type), Value: id.Value})
	}
	authzURLs := make([]string, 0, len(authzs))
	for i := range authzs {
		authzURLs = append(authzURLs, h.url(r, "authz", authzs[i].ID))
	}
	dto := map[string]any{
		fieldStatus:      string(order.State),
		"expires":        order.ExpiresAt.Format(time.RFC3339),
		"identifiers":    identifiers,
		"authorizations": authzURLs,
		"finalize":       h.url(r, "order", order.ID, "finalize"),
	}
	if order.State == domain.OrderValid {
		dto["certificate"] = h.url(r, "cert", order.ID)
	}
	return dto
}

func (h *Handler) authzDTO(r *http.Request, authz domain.Authorization, ch domain.Challenge) map[string]any {
	return map[string]any{
		fieldStatus:  string(authz.Status),
		"expires":    authz.ExpiresAt.Format(time.RFC3339),
		"identifier": identifierDTO{Type: string(authz.Identifier.Type), Value: authz.Identifier.Value},
		"challenges": []map[string]any{h.challengeDTO(r, ch)},
	}
}

func (h *Handler) challengeDTO(r *http.Request, ch domain.Challenge) map[string]any {
	dto := map[string]any{
		"type":      string(ch.Type),
		"url":       h.url(r, "challenge", ch.ID),
		fieldStatus: string(ch.Status),
		"token":     ch.Token,
	}
	if ch.ValidatedAt != nil {
		dto["validated"] = ch.ValidatedAt.Format(time.RFC3339)
	}
	return dto
}
