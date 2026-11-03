package signerd

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
)

// HandlerConfig is explicit local authorization, never supplied by the caller.
// RootCRLs are signed offline and distributed through the recovery read route.
type HandlerConfig struct {
	ControlIdentities []string
	CRLs              *mtls.CRLs
	RootCRLs          func(string) ([]byte, error)
}

// Handler serves only management-domain mTLS. CRL retrieval alone bypasses
// revocation freshness; it is read-only signed public material, not authority.
func (e *Engine) Handler(cfg HandlerConfig) (http.Handler, error) {
	controls := map[string]bool{}
	for _, s := range cfg.ControlIdentities {
		i, err := mtls.ParseIdentity(s)
		if err != nil || i.Service != "control" || i.Installation != e.installation {
			return nil, ErrInvalid
		}
		controls[s] = true
	}
	if cfg.CRLs == nil {
		return nil, ErrInvalid
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/crls/{issuer}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("issuer")
		var der []byte
		var err error
		if id == "vpn-root" || id == "management-root" {
			if cfg.RootCRLs == nil {
				err = ErrNotFound
			} else {
				der, err = cfg.RootCRLs(id)
			}
		} else {
			der, err = e.CRL(r.Context(), id)
		}
		if err != nil {
			writeError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(der)
	})
	mux.HandleFunc("GET /api/v1/issuers/{issuer}", func(w http.ResponseWriter, r *http.Request) {
		i, ok := e.issuers[r.PathValue("issuer")]
		if !ok {
			writeError(w, ErrNotFound)
			return
		}
		writeJSON(w, map[string]any{"certificate_der": i.Certificate.Raw})
	})
	mux.HandleFunc("POST /api/v1/certificates", func(w http.ResponseWriter, r *http.Request) {
		caller, _, err := e.authorize(r, cfg.CRLs)
		if err != nil {
			writeError(w, err)
			return
		}
		if !controls[caller] {
			writeError(w, ErrForbidden)
			return
		}
		var in Request
		if err = decode(w, r, &in); err != nil {
			writeError(w, ErrInvalid)
			return
		}
		if (in.Profile != VPNClient && in.Profile != ManagementHuman) || in.RenewalFrom != "" {
			writeError(w, ErrForbidden)
			return
		}
		result, err := e.Sign(r.Context(), caller, in)
		respond(w, result, err)
	})
	mux.HandleFunc("GET /api/v1/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		caller, _, err := e.authorize(r, cfg.CRLs)
		if err != nil {
			writeError(w, err)
			return
		}
		result, err := e.Lookup(r.Context(), caller, r.PathValue("id"))
		respond(w, result, err)
	})
	mux.HandleFunc("POST /api/v1/revocations", func(w http.ResponseWriter, r *http.Request) {
		caller, _, err := e.authorize(r, cfg.CRLs)
		if err != nil {
			writeError(w, err)
			return
		}
		if !controls[caller] {
			writeError(w, ErrForbidden)
			return
		}
		var in RevokeRequest
		if err = decode(w, r, &in); err != nil {
			writeError(w, ErrInvalid)
			return
		}
		result, err := e.Revoke(r.Context(), caller, in, VPNClient)
		respond(w, result, err)
	})
	mux.HandleFunc("POST /api/v1/renew", func(w http.ResponseWriter, r *http.Request) {
		caller, peer, err := e.authorize(r, cfg.CRLs)
		if err != nil {
			writeError(w, err)
			return
		}
		var in Renewal
		if err = decode(w, r, &in); err != nil {
			writeError(w, ErrInvalid)
			return
		}
		result, err := e.Renew(r.Context(), caller, peer, in)
		respond(w, result, err)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, chain, err := mtls.Peer(r.TLS, e.installation, time.Now())
		if err != nil {
			writeError(w, ErrForbidden)
			return
		}
		recovery := r.Method == http.MethodGet && (r.URL.Path == "/api/v1/crls/management" || r.URL.Path == "/api/v1/crls/vpn" || r.URL.Path == "/api/v1/crls/management-root" || r.URL.Path == "/api/v1/crls/vpn-root")
		if !recovery {
			if err = cfg.CRLs.Check(chain, time.Now()); err != nil {
				writeError(w, ErrForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func (e *Engine) authorize(r *http.Request, lists *mtls.CRLs) (string, *x509.Certificate, error) {
	i, chain, err := mtls.Peer(r.TLS, e.installation, time.Now())
	if err != nil {
		return "", nil, ErrForbidden
	}
	if err = lists.Check(chain, time.Now()); err != nil {
		return "", nil, ErrForbidden
	}
	s, _ := i.URI()
	return s, chain[0], nil
}
func decode(w http.ResponseWriter, r *http.Request, out any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}
func respond(w http.ResponseWriter, out any, err error) {
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, out)
}
func writeJSON(w http.ResponseWriter, out any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
func writeError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	detail := "signer unavailable"
	switch {
	case errors.Is(err, ErrInvalid):
		status = http.StatusBadRequest
		detail = ErrInvalid.Error()
	case errors.Is(err, ErrConflict):
		status = http.StatusConflict
		detail = ErrConflict.Error()
	case errors.Is(err, ErrForbidden):
		status = http.StatusForbidden
		detail = ErrForbidden.Error()
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
		detail = ErrNotFound.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"detail": detail})
}
