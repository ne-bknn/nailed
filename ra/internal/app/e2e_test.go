package app_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/acme"

	oidcadapter "github.com/ne-bknn/nailed/ra/internal/adapter/oidc"
	"github.com/ne-bknn/nailed/ra/internal/adapter/openbao"
	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/app"
	"github.com/ne-bknn/nailed/ra/internal/service"
	"github.com/ne-bknn/nailed/ra/internal/testutil"
	"github.com/ne-bknn/nailed/ra/migrations"
)

// The e2e test runs the full PLAN.md §8 tier-1 flow against the composed app:
// fake IdP → portal EAB mint → RFC 8555 enrollment driven by a real ACME
// client (x/crypto/acme) → certificate signed by containerized OpenBao.
// Attestation is the Phase 1 stub; everything else is the real pipeline.

const (
	tier1OID = "1.3.6.1.4.1.64266.1.1"
	tier2OID = "1.3.6.1.4.1.64266.1.2"
	clientID = "nailed-ra"
)

func TestMain(m *testing.M) {
	if err := testutil.EnsureContainerEnv(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestEnrollmentE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: needs a container runtime")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Postgres + migrations.
	dsn := testutil.StartPostgres(t, ctx)
	conn := connectRetry(t, ctx, dsn)
	if _, err := postgres.Migrate(ctx, conn, migrations.FS); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	_ = conn.Close(ctx)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)

	// OpenBao + PKI.
	baoAddr := testutil.StartOpenBao(t, ctx)
	bao := testutil.NewBaoClient(t, baoAddr, testutil.RootToken)
	rootPEM := testutil.SetupPKI(t, ctx, bao, map[string]string{"tier1": tier1OID, "tier2": tier2OID})
	gw := openbao.New(bao, "pki_int")

	// Fake IdP + verifier.
	idp := startFakeIDP(t)
	verifier, err := oidcadapter.New(ctx, idp.issuer(), clientID)
	if err != nil {
		t.Fatalf("oidc verifier: %v", err)
	}

	// The app needs its external URL before the server exists; indirect
	// through a late-bound handler.
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	handler = app.New(app.Config{
		ExternalURL:  srv.URL,
		OIDCIssuer:   idp.issuer(),
		OIDCClientID: clientID,
	}, app.Deps{
		Pool:      pool,
		CA:        gw,
		Verifier:  verifier,
		Validator: service.StubChallengeValidator{},
	}).Handler()

	// Agents bootstrap from /portal/config.
	cfgResp, err := http.Get(srv.URL + "/portal/config")
	if err != nil {
		t.Fatalf("portal config: %v", err)
	}
	var portalCfg map[string]string
	if err = json.NewDecoder(cfgResp.Body).Decode(&portalCfg); err != nil {
		t.Fatalf("portal config decode: %v", err)
	}
	_ = cfgResp.Body.Close()
	if portalCfg["issuer"] != idp.issuer() || portalCfg["client_id"] != clientID {
		t.Fatalf("portal config = %v, want issuer %s client %s", portalCfg, idp.issuer(), clientID)
	}

	// Portal: ID token → EAB.
	idToken := idp.mint(t, "alice", clientID)
	eab := mintEAB(t, srv.URL, idToken, "tier1", http.StatusOK)

	// ACME enrollment with a real client.
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hmacKey, err := base64.RawURLEncoding.DecodeString(eab["hmac_key"])
	if err != nil {
		t.Fatalf("hmac_key decode: %v", err)
	}
	cl := &acme.Client{Key: accountKey, DirectoryURL: eab["directory"]}

	acct, err := cl.Register(ctx, &acme.Account{
		ExternalAccountBinding: &acme.ExternalAccountBinding{KID: eab["key_id"], Key: hmacKey},
	}, acme.AcceptTOS)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if acct.Status != acme.StatusValid {
		t.Fatalf("account status %q, want valid", acct.Status)
	}

	order, err := cl.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "hardware-module", Value: "tpm-ak-serial-1"}})
	if err != nil {
		t.Fatalf("AuthorizeOrder: %v", err)
	}
	authz, err := cl.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatalf("GetAuthorization: %v", err)
	}
	var chal *acme.Challenge
	for _, c := range authz.Challenges {
		if c.Type == "device-attest-01" {
			chal = c
		}
	}
	if chal == nil {
		t.Fatalf("no device-attest-01 challenge in %+v", authz.Challenges)
	}
	if _, err = cl.Accept(ctx, chal); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if _, err = cl.WaitAuthorization(ctx, authz.URI); err != nil {
		t.Fatalf("WaitAuthorization: %v", err)
	}

	// The "hardware" key: distinct from the account key; CSR CN is a decoy
	// that must not survive into the cert (PLAN.md §9).
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "csr-injected-cn"},
	}, certKey)
	if err != nil {
		t.Fatal(err)
	}
	ders, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		t.Fatalf("CreateOrderCert: %v", err)
	}
	if len(ders) < 2 {
		t.Fatalf("got %d certs, want leaf + chain", len(ders))
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	// Subject comes from the SSO identity, not the CSR.
	if leaf.Subject.CommonName != "alice" {
		t.Errorf("CN = %q, want %q (the SSO subject)", leaf.Subject.CommonName, "alice")
	}
	if !certKey.PublicKey.Equal(leaf.PublicKey) {
		t.Error("issued cert public key != CSR key")
	}
	ekuOK := false
	for _, eku := range leaf.ExtKeyUsage {
		ekuOK = ekuOK || eku == x509.ExtKeyUsageClientAuth
	}
	if !ekuOK {
		t.Errorf("EKU = %v, want ClientAuth", leaf.ExtKeyUsage)
	}
	oidOK := false
	for _, p := range leaf.PolicyIdentifiers {
		oidOK = oidOK || p.String() == tier1OID
	}
	if !oidOK {
		t.Errorf("policy OIDs = %v, want %s", leaf.PolicyIdentifiers, tier1OID)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("bad root PEM")
	}
	inters := x509.NewCertPool()
	for _, der := range ders[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse chain cert: %v", err)
		}
		inters.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("chain verification: %v", err)
	}

	t.Run("eab is single-use", func(t *testing.T) {
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cl2 := &acme.Client{Key: otherKey, DirectoryURL: eab["directory"]}
		_, err = cl2.Register(ctx, &acme.Account{
			ExternalAccountBinding: &acme.ExternalAccountBinding{KID: eab["key_id"], Key: hmacKey},
		}, acme.AcceptTOS)
		if err == nil {
			t.Fatal("Register with a spent EAB succeeded, want rejection")
		}
	})

	t.Run("portal rejects garbage token", func(t *testing.T) {
		mintEAB(t, srv.URL, "not-a-token", "tier1", http.StatusUnauthorized)
	})

	t.Run("tier2 not open yet", func(t *testing.T) {
		mintEAB(t, srv.URL, idp.mint(t, "alice", clientID), "tier2", http.StatusForbidden)
	})
}

// mintEAB calls the portal and, on wantStatus == 200, returns the response.
func mintEAB(t *testing.T, base, idToken, tier string, wantStatus int) map[string]string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"/portal/eab",
		bytes.NewBufferString(fmt.Sprintf(`{"tier":%q}`, tier)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+idToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("portal request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != wantStatus {
		t.Fatalf("portal status = %d, want %d", resp.StatusCode, wantStatus)
	}
	if wantStatus != http.StatusOK {
		return nil
	}
	var out map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("portal response: %v", err)
	}
	for _, k := range []string{"key_id", "hmac_key", "directory"} {
		if out[k] == "" {
			t.Fatalf("portal response missing %q: %v", k, out)
		}
	}
	return out
}

// fakeIDP is a minimal OIDC issuer: discovery + JWKS + RS256-signed ID tokens.
type fakeIDP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	signer jose.Signer
}

func startFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", "test-key"),
	)
	if err != nil {
		t.Fatal(err)
	}

	idp := &fakeIDP{key: key, signer: signer}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idp.issuer(),
			"jwks_uri":                              idp.issuer() + "/keys",
			"authorization_endpoint":                idp.issuer() + "/auth",
			"token_endpoint":                        idp.issuer() + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "test-key", Algorithm: "RS256", Use: "sig"},
		}})
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func (f *fakeIDP) issuer() string { return f.srv.URL }

// mint signs an ID token for the subject.
func (f *fakeIDP) mint(t *testing.T, subject, audience string) string {
	t.Helper()
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss":   f.issuer(),
		"sub":   subject,
		"aud":   audience,
		"exp":   now.Add(5 * time.Minute).Unix(),
		"iat":   now.Unix(),
		"email": subject + "@corp.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	jws, err := f.signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func connectRetry(t *testing.T, ctx context.Context, dsn string) *pgx.Conn {
	t.Helper()
	for attempt := 0; ; attempt++ {
		conn, err := pgx.Connect(ctx, dsn)
		if err == nil {
			return conn
		}
		if attempt >= 20 {
			t.Fatalf("connect: %v", err)
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
}
