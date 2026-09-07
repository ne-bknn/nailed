package enroll

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/ne-bknn/nailed/enroll/attobj"
)

// fakeACME is an in-process RFC 8555 server with the device-attest-01
// challenge: enough of directory / newNonce / newAccount (EAB) / newOrder /
// authz / challenge / finalize / certificate / revokeCert / renewalInfo for
// Enroll, Revoke and RenewalInfo to run end to end. Every POST is a JWS the
// server verifies for real (single signature, ES256/RS256, an unused nonce
// it issued, url, kid or jwk, signature under the account key it saw at
// newAccount), so the client's envelope is exercised, not just its payload.
type fakeACME struct {
	t   testing.TB
	srv *httptest.Server

	caKey  *ecdsa.PrivateKey
	caDER  []byte
	caCert *x509.Certificate

	eabKID string
	eabKey []byte

	// stub accepts an empty {} challenge payload (RA_ATTESTATION=stub).
	stub bool
	// rejectKID answers every kid-authenticated POST with
	// accountDoesNotExist, simulating a deactivated account.
	rejectKID bool
	// ari, when set, is served as the renewalInfo resource: it receives the
	// RFC 9773 certificate id and returns the window to advertise.
	ari func(certID string) (*RenewalWindow, bool)
	// validity of issued leaves.
	validity time.Duration

	mu       sync.Mutex
	seq      int
	nonces   map[string]struct{}
	accounts map[string]crypto.PublicKey
	orders   map[string]*fakeOrder
	authzs   map[string]*fakeAuthz
	certs    map[string][]byte
	// payloads records every challenge POST payload, in order.
	payloads [][]byte
	// tokens records the challenge tokens handed out, in order.
	tokens  []string
	revoked []fakeRevocation
}

type fakeOrder struct {
	status      string
	identifier  string
	authzURL    string
	finalizeURL string
	certURL     string
}

type fakeAuthz struct {
	status  string
	token   string
	chalURL string
	orderID string
}

type fakeRevocation struct {
	der    []byte
	reason int
	kid    string
}

func newFakeACME(tb testing.TB) *fakeACME {
	tb.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake nailed CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		tb.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		tb.Fatal(err)
	}
	f := &fakeACME{
		t:        tb,
		caKey:    caKey,
		caDER:    caDER,
		caCert:   caCert,
		eabKID:   "eab-kid-1",
		eabKey:   bytes.Repeat([]byte{0x42}, 32),
		validity: 24 * time.Hour,
		nonces:   map[string]struct{}{},
		accounts: map[string]crypto.PublicKey{},
		orders:   map[string]*fakeOrder{},
		authzs:   map[string]*fakeAuthz{},
		certs:    map[string][]byte{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /directory", f.directory)
	mux.HandleFunc("HEAD /new-nonce", f.newNonce)
	mux.HandleFunc("GET /new-nonce", f.newNonce)
	mux.HandleFunc("POST /new-account", f.newAccount)
	mux.HandleFunc("POST /new-order", f.newOrder)
	mux.HandleFunc("POST /authz/{id}", f.authz)
	mux.HandleFunc("POST /chal/{id}", f.challenge)
	mux.HandleFunc("POST /finalize/{id}", f.finalize)
	mux.HandleFunc("POST /cert/{id}", f.certificate)
	mux.HandleFunc("POST /revoke-cert", f.revokeCert)
	mux.HandleFunc("GET /renewal-info/{id}", f.renewalInfo)
	f.srv = httptest.NewServer(mux)
	tb.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) url(path string) string { return f.srv.URL + path }

func (f *fakeACME) directoryURL() string { return f.url("/directory") }

func (f *fakeACME) eab() *EAB {
	return &EAB{KeyID: f.eabKID, HMACKey: f.eabKey, Directory: f.directoryURL()}
}

func (f *fakeACME) nextID() string {
	f.seq++
	return strconv.Itoa(f.seq)
}

// issueNonce mints a nonce and remembers it as unused.
func (f *fakeACME) issueNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	n := base64.RawURLEncoding.EncodeToString(b[:])
	f.mu.Lock()
	f.nonces[n] = struct{}{}
	f.mu.Unlock()
	return n
}

// consumeNonce reports whether n was issued and unused, and burns it.
func (f *fakeACME) consumeNonce(n string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.nonces[n]; !ok {
		return false
	}
	delete(f.nonces, n)
	return true
}

func (f *fakeACME) header(w http.ResponseWriter) {
	w.Header().Set("Replay-Nonce", f.issueNonce())
	w.Header().Set("Cache-Control", "no-store")
}

func (f *fakeACME) writeJSON(w http.ResponseWriter, status int, v any) {
	f.header(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeACME) problem(w http.ResponseWriter, status int, typ, detail string) {
	f.header(w)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"type":   "urn:ietf:params:acme:error:" + typ,
		"detail": detail,
	})
}

func (f *fakeACME) directory(w http.ResponseWriter, _ *http.Request) {
	dir := map[string]any{
		"newNonce":   f.url("/new-nonce"),
		"newAccount": f.url("/new-account"),
		"newOrder":   f.url("/new-order"),
		"revokeCert": f.url("/revoke-cert"),
		"keyChange":  f.url("/key-change"),
	}
	if f.ari != nil {
		dir["renewalInfo"] = f.url("/renewal-info")
	}
	f.writeJSON(w, http.StatusOK, dir)
}

func (f *fakeACME) newNonce(w http.ResponseWriter, r *http.Request) {
	f.header(w)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// verified is a JWS request the server accepted.
type verified struct {
	payload []byte
	kid     string
	jwk     crypto.PublicKey
}

// verifyJWS checks the envelope per RFC 8555 §6.2 and returns the payload.
// On failure the problem is already written and ok is false.
func (f *fakeACME) verifyJWS(w http.ResponseWriter, r *http.Request) (*verified, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		f.problem(w, http.StatusBadRequest, "malformed", "read body")
		return nil, false
	}
	jws, err := jose.ParseSigned(string(body), []jose.SignatureAlgorithm{jose.ES256, jose.RS256})
	if err != nil {
		f.problem(w, http.StatusBadRequest, "malformed", "parse jws: "+err.Error())
		return nil, false
	}
	if len(jws.Signatures) != 1 {
		f.problem(w, http.StatusBadRequest, "malformed", "exactly one signature required")
		return nil, false
	}
	sig := jws.Signatures[0]
	prot := sig.Protected
	if !f.consumeNonce(prot.Nonce) {
		f.problem(w, http.StatusBadRequest, "badNonce", "nonce unknown, used or expired")
		return nil, false
	}
	if u, _ := prot.ExtraHeaders["url"].(string); u != f.url(r.URL.Path) {
		f.problem(w, http.StatusBadRequest, "malformed", fmt.Sprintf("url %q != %q", u, f.url(r.URL.Path)))
		return nil, false
	}
	var key crypto.PublicKey
	v := &verified{}
	switch {
	case prot.JSONWebKey != nil && prot.KeyID != "":
		f.problem(w, http.StatusBadRequest, "malformed", "jwk and kid both present")
		return nil, false
	case prot.JSONWebKey != nil:
		if r.URL.Path != "/new-account" {
			f.problem(w, http.StatusBadRequest, "malformed", "jwk only allowed at newAccount")
			return nil, false
		}
		key = prot.JSONWebKey.Key
		v.jwk = key
	case prot.KeyID != "":
		if f.rejectKID {
			f.problem(w, http.StatusBadRequest, "accountDoesNotExist", "account deactivated")
			return nil, false
		}
		f.mu.Lock()
		key = f.accounts[prot.KeyID]
		f.mu.Unlock()
		if key == nil {
			f.problem(w, http.StatusBadRequest, "accountDoesNotExist", "unknown kid")
			return nil, false
		}
		v.kid = prot.KeyID
	default:
		f.problem(w, http.StatusBadRequest, "malformed", "no jwk or kid")
		return nil, false
	}
	payload, err := jws.Verify(key)
	if err != nil {
		f.problem(w, http.StatusUnauthorized, "unauthorized", "signature: "+err.Error())
		return nil, false
	}
	v.payload = payload
	return v, true
}

// verifyEAB checks the RFC 8555 §7.3.4 external account binding: HS256 by
// the minted key, kid = the EAB key id, url = newAccount, payload = the
// outer JWK.
func (f *fakeACME) verifyEAB(raw json.RawMessage, outer crypto.PublicKey) error {
	eab, err := jose.ParseSigned(string(raw), []jose.SignatureAlgorithm{jose.HS256})
	if err != nil {
		return fmt.Errorf("parse eab: %w", err)
	}
	if len(eab.Signatures) != 1 {
		return fmt.Errorf("eab: %d signatures", len(eab.Signatures))
	}
	prot := eab.Signatures[0].Protected
	if prot.KeyID != f.eabKID {
		return fmt.Errorf("eab kid %q", prot.KeyID)
	}
	if u, _ := prot.ExtraHeaders["url"].(string); u != f.url("/new-account") {
		return fmt.Errorf("eab url %q", u)
	}
	if prot.Nonce != "" {
		return errors.New("eab must not carry a nonce")
	}
	payload, err := eab.Verify(f.eabKey)
	if err != nil {
		return fmt.Errorf("eab mac: %w", err)
	}
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(payload, &jwk); err != nil {
		return fmt.Errorf("eab payload: %w", err)
	}
	eq, ok := jwk.Key.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(outer) {
		return errors.New("eab payload key != account key")
	}
	return nil
}

func (f *fakeACME) newAccount(w http.ResponseWriter, r *http.Request) {
	v, ok := f.verifyJWS(w, r)
	if !ok {
		return
	}
	if v.jwk == nil {
		f.problem(w, http.StatusBadRequest, "malformed", "newAccount needs jwk")
		return
	}
	var req struct {
		OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
		TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(v.payload, &req); err != nil {
		f.problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	if req.OnlyReturnExisting {
		f.problem(w, http.StatusBadRequest, "accountDoesNotExist", "no account for key")
		return
	}
	if len(req.ExternalAccountBinding) == 0 {
		f.problem(w, http.StatusForbidden, "externalAccountRequired", "EAB required")
		return
	}
	if err := f.verifyEAB(req.ExternalAccountBinding, v.jwk); err != nil {
		f.problem(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	f.mu.Lock()
	url := f.url("/acct/" + f.nextID())
	f.accounts[url] = v.jwk
	f.mu.Unlock()
	w.Header().Set("Location", url)
	f.writeJSON(w, http.StatusCreated, map[string]any{"status": "valid", "orders": url + "/orders"})
}

func (f *fakeACME) newOrder(w http.ResponseWriter, r *http.Request) {
	v, ok := f.verifyJWS(w, r)
	if !ok || v.kid == "" {
		if ok {
			f.problem(w, http.StatusBadRequest, "malformed", "newOrder needs kid")
		}
		return
	}
	var req struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if err := json.Unmarshal(v.payload, &req); err != nil || len(req.Identifiers) != 1 {
		f.problem(w, http.StatusBadRequest, "malformed", "one identifier required")
		return
	}
	id := req.Identifiers[0]
	if id.Type != "hardware-module" {
		f.problem(w, http.StatusBadRequest, "unsupportedIdentifier", id.Type)
		return
	}
	if _, err := attobj.ParseHardwareModule(id.Value); err != nil {
		f.problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	f.mu.Lock()
	oid := f.nextID()
	aid := f.nextID()
	var tok [32]byte
	_, _ = rand.Read(tok[:])
	token := base64.RawURLEncoding.EncodeToString(tok[:])
	order := &fakeOrder{
		status:      "pending",
		identifier:  id.Value,
		authzURL:    f.url("/authz/" + aid),
		finalizeURL: f.url("/finalize/" + oid),
	}
	f.orders[oid] = order
	f.authzs[aid] = &fakeAuthz{status: "pending", token: token, chalURL: f.url("/chal/" + aid), orderID: oid}
	f.tokens = append(f.tokens, token)
	f.mu.Unlock()
	w.Header().Set("Location", f.url("/order/"+oid))
	f.writeJSON(w, http.StatusCreated, orderJSON(order))
}

func orderJSON(o *fakeOrder) map[string]any {
	out := map[string]any{
		"status":         o.status,
		"expires":        time.Now().Add(time.Hour).Format(time.RFC3339),
		"identifiers":    []map[string]string{{"type": "hardware-module", "value": o.identifier}},
		"authorizations": []string{o.authzURL},
		"finalize":       o.finalizeURL,
	}
	if o.certURL != "" {
		out["certificate"] = o.certURL
	}
	return out
}

func authzJSON(a *fakeAuthz, identifier string) map[string]any {
	return map[string]any{
		"status":     a.status,
		"identifier": map[string]string{"type": "hardware-module", "value": identifier},
		"challenges": []map[string]string{{
			"type": "device-attest-01", "url": a.chalURL, "token": a.token, "status": a.status,
		}},
	}
}

func (f *fakeACME) authz(w http.ResponseWriter, r *http.Request) {
	v, ok := f.verifyJWS(w, r)
	if !ok {
		return
	}
	if len(bytes.TrimSpace(v.payload)) != 0 {
		f.problem(w, http.StatusBadRequest, "malformed", "POST-as-GET must have an empty payload")
		return
	}
	f.mu.Lock()
	a := f.authzs[r.PathValue("id")]
	var identifier string
	if a != nil {
		identifier = f.orders[a.orderID].identifier
	}
	f.mu.Unlock()
	if a == nil {
		f.problem(w, http.StatusNotFound, "malformed", "no such authorization")
		return
	}
	f.writeJSON(w, http.StatusOK, authzJSON(a, identifier))
}

// challenge is the device-attest-01 response endpoint (draft §5,
// docs/ATTESTATION.md §4). It records the raw payload for the tests.
func (f *fakeACME) challenge(w http.ResponseWriter, r *http.Request) {
	v, ok := f.verifyJWS(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	a := f.authzs[r.PathValue("id")]
	f.payloads = append(f.payloads, bytes.Clone(v.payload))
	f.mu.Unlock()
	if a == nil {
		f.problem(w, http.StatusNotFound, "malformed", "no such challenge")
		return
	}
	accepted := f.stub && bytes.Equal(bytes.TrimSpace(v.payload), []byte("{}"))
	var reason string
	if !accepted {
		if _, err := attobj.ParseChallengeResponse(v.payload); err != nil {
			reason = err.Error()
		} else {
			accepted = true
		}
	}
	f.mu.Lock()
	if accepted {
		a.status = "valid"
		f.orders[a.orderID].status = "ready"
	} else {
		a.status = "invalid"
		f.orders[a.orderID].status = "invalid"
	}
	f.mu.Unlock()
	if !accepted {
		f.problem(w, http.StatusBadRequest, "badAttestationStatement", reason)
		return
	}
	f.writeJSON(w, http.StatusOK, map[string]string{
		"type": "device-attest-01", "url": a.chalURL, "token": a.token, "status": "valid",
	})
}

func (f *fakeACME) finalize(w http.ResponseWriter, r *http.Request) {
	v, ok := f.verifyJWS(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	oid := r.PathValue("id")
	o := f.orders[oid]
	f.mu.Unlock()
	if o == nil {
		f.problem(w, http.StatusNotFound, "malformed", "no such order")
		return
	}
	if o.status != "ready" {
		f.problem(w, http.StatusForbidden, "orderNotReady", o.status)
		return
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(v.payload, &req); err != nil {
		f.problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		f.problem(w, http.StatusBadRequest, "badCSR", err.Error())
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err == nil {
		err = csr.CheckSignature()
	}
	if err != nil {
		f.problem(w, http.StatusBadRequest, "badCSR", err.Error())
		return
	}
	leaf, err := f.issue(csr)
	if err != nil {
		f.problem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}
	f.mu.Lock()
	o.certURL = f.url("/cert/" + oid)
	o.status = "valid"
	f.certs[oid] = leaf
	f.mu.Unlock()
	w.Header().Set("Location", f.url("/order/"+oid))
	f.writeJSON(w, http.StatusOK, orderJSON(o))
}

// issue signs a leaf for the CSR key under the fake CA.
func (f *fakeACME) issue(csr *x509.CertificateRequest) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      csr.Subject,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(f.validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
}

func (f *fakeACME) certificate(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.verifyJWS(w, r); !ok {
		return
	}
	f.mu.Lock()
	leaf := f.certs[r.PathValue("id")]
	f.mu.Unlock()
	if leaf == nil {
		f.problem(w, http.StatusNotFound, "malformed", "no such certificate")
		return
	}
	f.header(w)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: leaf})
	_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: f.caDER})
}

func (f *fakeACME) revokeCert(w http.ResponseWriter, r *http.Request) {
	v, ok := f.verifyJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason"`
	}
	if err := json.Unmarshal(v.payload, &req); err != nil {
		f.problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(req.Certificate)
	if err != nil {
		f.problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		f.problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	f.mu.Lock()
	f.revoked = append(f.revoked, fakeRevocation{der: der, reason: req.Reason, kid: v.kid})
	f.mu.Unlock()
	f.header(w)
	w.WriteHeader(http.StatusOK)
}

func (f *fakeACME) renewalInfo(w http.ResponseWriter, r *http.Request) {
	if f.ari == nil {
		http.NotFound(w, r)
		return
	}
	win, ok := f.ari(r.PathValue("id"))
	if !ok {
		f.problem(w, http.StatusNotFound, "malformed", "unknown certificate")
		return
	}
	out := map[string]any{
		"suggestedWindow": map[string]string{
			"start": win.Start.Format(time.RFC3339Nano),
			"end":   win.End.Format(time.RFC3339Nano),
		},
	}
	if win.ExplanationURL != "" {
		out["explanationURL"] = win.ExplanationURL
	}
	w.Header().Set("Retry-After", "3600")
	f.writeJSON(w, http.StatusOK, out)
}

// seenPayloads returns a copy of the recorded challenge payloads.
func (f *fakeACME) seenPayloads() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]byte, len(f.payloads))
	copy(out, f.payloads)
	return out
}

// parseARICertID is the test oracle for ARICertID: the inverse mapping per
// RFC 9773 §4.1.
func parseARICertID(id string) ([]byte, *big.Int, error) {
	parts := strings.Split(id, ".")
	if len(parts) != 2 {
		return nil, nil, fmt.Errorf("want 2 parts, got %d", len(parts))
	}
	aki, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, err
	}
	content, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, err
	}
	if len(content) == 0 {
		return nil, nil, errors.New("empty serial")
	}
	// DER INTEGER content is two's complement; a leading 0x00 keeps a
	// high-bit serial positive.
	if content[0]&0x80 != 0 {
		return nil, nil, errors.New("negative serial")
	}
	return aki, new(big.Int).SetBytes(content), nil
}
