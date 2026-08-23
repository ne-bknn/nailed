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
var acceptedAlgs = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.RS256, jose.EdDSA}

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

// parseJWS verifies the outer JWS per RFC 8555 §6: single signature, allowed
// alg, all ACME headers taken from the protected header only, fresh nonce,
// url binding, and jwk XOR kid authentication.
func (h *Handler) parseJWS(r *http.Request, wantKID bool) (*jwsRequest, *problem) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		return nil, malformed("cannot read body")
	}
	jws, err := jose.ParseSigned(string(body), acceptedAlgs)
	if err != nil {
		return nil, malformed("cannot parse JWS: " + err.Error())
	}
	if len(jws.Signatures) != 1 {
		return nil, malformed("want exactly one signature")
	}
	protected := jws.Signatures[0].Protected

	if protected.Nonce == "" {
		return nil, badNonce("no nonce")
	}
	ok, err := h.ACME.ConsumeNonce(r.Context(), protected.Nonce)
	if err != nil {
		return nil, serverInternal()
	}
	if !ok {
		return nil, badNonce("nonce unknown, used or expired")
	}

	wantURL := h.ExternalURL + r.URL.Path
	if gotURL, _ := protected.ExtraHeaders["url"].(string); gotURL != wantURL {
		return nil, malformed("url header does not match request URL")
	}

	req := &jwsRequest{}
	switch {
	case protected.JSONWebKey != nil && protected.KeyID != "":
		return nil, malformed("jwk and kid are mutually exclusive")
	case protected.JSONWebKey != nil:
		if wantKID {
			return nil, malformed("this endpoint requires kid authentication")
		}
		if !protected.JSONWebKey.Valid() || !protected.JSONWebKey.IsPublic() {
			return nil, malformed("invalid jwk")
		}
		req.payload, err = jws.Verify(protected.JSONWebKey)
		if err != nil {
			return nil, unauthorized("signature verification failed")
		}
		req.jwk = protected.JSONWebKey
	case protected.KeyID != "":
		acc, p := h.accountFromKID(r, protected.KeyID)
		if p != nil {
			return nil, p
		}
		if !acc.Active() {
			return nil, unauthorized("account is not active")
		}
		req.payload, err = jws.Verify(acc.PublicKey)
		if err != nil {
			return nil, unauthorized("signature verification failed")
		}
		req.account = &acc
	default:
		return nil, malformed("neither jwk nor kid present")
	}

	req.postAsGet = len(req.payload) == 0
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
