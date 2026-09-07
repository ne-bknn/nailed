package acmeapi

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-jose/go-jose/v4"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// acceptedAlgs is the JWS algorithm allowlist (RFC 8555 §6.2). HS256 is only
// ever accepted inside the EAB inner JWS, never on the outer request.
func acceptedAlgs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.RS256, jose.EdDSA}
}

// maxBodyBytes caps a request body; the largest ACME payload is a CSR.
const maxBodyBytes = 1 << 17

// jwsRequest is a verified ACME request envelope.
type jwsRequest struct {
	payload   []byte
	postAsGet bool
	// account is set for kid-authenticated requests.
	account *domain.Account
	// jwk is set for jwk-authenticated requests (newAccount only).
	jwk *jose.JSONWebKey
}

// newJWSRequest wraps a verified payload; an empty one is POST-as-GET
// (RFC 8555 §6.3).
func newJWSRequest(payload []byte) *jwsRequest {
	return &jwsRequest{payload: payload, postAsGet: len(payload) == 0}
}

// parseJWS verifies the outer JWS per RFC 8555 §6: single signature, allowed
// alg, all ACME headers taken from the protected header only, fresh nonce,
// url binding, and jwk XOR kid authentication.
func (h *Handler) parseJWS(r *http.Request, wantKID bool) (*jwsRequest, *problem) {
	jws, p := readJWS(r)
	if p != nil {
		return nil, p
	}
	protected := jws.Signatures[0].Protected
	if p := h.checkProtected(r, protected); p != nil {
		return nil, p
	}
	return h.authenticate(r, jws, protected, wantKID)
}

// readJWS reads the body and parses it as a single-signature JWS.
func readJWS(r *http.Request) (*jose.JSONWebSignature, *problem) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		return nil, malformed("cannot read body")
	}
	jws, err := jose.ParseSigned(string(body), acceptedAlgs())
	if err != nil {
		return nil, malformed("cannot parse JWS: " + err.Error())
	}
	if len(jws.Signatures) != 1 {
		return nil, malformed("want exactly one signature")
	}
	return jws, nil
}

// checkProtected spends the nonce (RFC 8555 §6.5) and binds the JWS to the
// request URL (§6.4). A missing or non-string url header never matches.
func (h *Handler) checkProtected(r *http.Request, protected jose.Header) *problem {
	if protected.Nonce == "" {
		return badNonce("no nonce")
	}
	ok, err := h.ACME.ConsumeNonce(r.Context(), protected.Nonce)
	if err != nil {
		return serverInternal()
	}
	if !ok {
		return badNonce("nonce unknown, used or expired")
	}
	wantURL := h.ExternalURL + r.URL.Path
	if gotURL, isString := protected.ExtraHeaders["url"].(string); !isString || gotURL != wantURL {
		return malformed("url header does not match request URL")
	}
	return nil
}

// authenticate verifies the signature with the embedded jwk or with the key of
// the account named by kid — exactly one of the two must be present (RFC 8555
// §6.2). With wantKID the jwk form is rejected, which is every endpoint but
// newAccount.
func (h *Handler) authenticate(
	r *http.Request, jws *jose.JSONWebSignature, protected jose.Header, wantKID bool,
) (*jwsRequest, *problem) {
	switch {
	case protected.JSONWebKey != nil && protected.KeyID != "":
		return nil, malformed("jwk and kid are mutually exclusive")
	case protected.JSONWebKey != nil:
		if wantKID {
			return nil, malformed("this endpoint requires kid authentication")
		}
		return verifyWithJWK(jws, protected.JSONWebKey)
	case protected.KeyID != "":
		return h.verifyWithKID(r, jws, protected.KeyID)
	default:
		return nil, malformed("neither jwk nor kid present")
	}
}

// verifyWithJWK is the newAccount path: the embedded public key signs for
// itself; binding it to an identity is the EAB's job.
func verifyWithJWK(jws *jose.JSONWebSignature, jwk *jose.JSONWebKey) (*jwsRequest, *problem) {
	if !jwk.Valid() || !jwk.IsPublic() {
		return nil, malformed("invalid jwk")
	}
	payload, err := jws.Verify(jwk)
	if err != nil {
		return nil, unauthorized("signature verification failed")
	}
	req := newJWSRequest(payload)
	req.jwk = jwk
	return req, nil
}

// verifyWithKID resolves the account behind kid and verifies with its stored
// key; a deactivated or revoked account fails before the signature is checked.
func (h *Handler) verifyWithKID(r *http.Request, jws *jose.JSONWebSignature, kid string) (*jwsRequest, *problem) {
	acc, p := h.accountFromKID(r, kid)
	if p != nil {
		return nil, p
	}
	if !acc.Active() {
		return nil, unauthorized("account is not active")
	}
	payload, err := jws.Verify(acc.PublicKey)
	if err != nil {
		return nil, unauthorized("signature verification failed")
	}
	req := newJWSRequest(payload)
	req.account = &acc
	return req, nil
}

// accountFromKID resolves the kid header — which must be this server's
// account URL — to the account.
func (h *Handler) accountFromKID(r *http.Request, kid string) (domain.Account, *problem) {
	tier := r.PathValue("tier")
	prefix := h.ExternalURL + "/acme/" + tier + "/account/"
	id, ok := strings.CutPrefix(kid, prefix)
	if !ok || id == "" || strings.Contains(id, "/") {
		return domain.Account{}, malformed("kid is not an account URL of this server")
	}
	acc, err := h.ACME.Account(r.Context(), id)
	if err != nil {
		var nf port.NotFoundError
		if errors.As(err, &nf) {
			return domain.Account{}, accountDoesNotExist("unknown account")
		}
		return domain.Account{}, serverInternal()
	}
	return acc, nil
}
