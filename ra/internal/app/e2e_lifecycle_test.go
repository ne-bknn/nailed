package app_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/acme"

	oidcadapter "github.com/ne-bknn/nailed/ra/internal/adapter/oidc"
	"github.com/ne-bknn/nailed/ra/internal/adapter/openbao"
	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/app"
	"github.com/ne-bknn/nailed/ra/internal/ari"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
	"github.com/ne-bknn/nailed/ra/internal/testutil"
	"github.com/ne-bknn/nailed/ra/migrations"
)

// The lifecycle e2e drives docs/ATTESTATION.md §5 against the composed app
// with containerized Postgres + OpenBao and the stub validator: renewal on
// the persistent account, revokeCert (kid and jwk), ARI, the CRL
// distribution point with its disk cache, the portal certificate list,
// self-revoke and by-device revoke, and account deactivation.

const (
	acmeErr      = "urn:ietf:params:acme:error:"
	tier1Dir     = "/acme/tier1/directory"
	hardwareType = "hardware-module"
)

// stack is the running RA plus everything the subtests need to talk to it.
type stack struct {
	srv      *httptest.Server
	app      *app.App
	pool     *pgxpool.Pool
	repos    *postgres.Repos
	idp      *fakeIDP
	verifier *oidcadapter.Verifier
	crlPath  string
}

// enrolled is one issued certificate with the keys that obtained it.
type enrolled struct {
	subject string
	client  *acme.Client
	acctURI string
	acctKey *ecdsa.PrivateKey
	certKey *ecdsa.PrivateKey
	leaf    *x509.Certificate
	der     []byte
}

func startStack(t *testing.T, ctx context.Context) *stack {
	t.Helper()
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

	baoAddr := testutil.StartOpenBao(t, ctx)
	bao := testutil.NewBaoClient(t, baoAddr, testutil.RootToken)
	testutil.SetupPKI(t, ctx, bao, map[string]string{"tier1": tier1OID, "tier2": tier2OID})
	gw := openbao.New(bao, "pki_int")

	idp := startFakeIDP(t)
	verifier, err := oidcadapter.New(ctx, idp.issuer(), clientID)
	if err != nil {
		t.Fatalf("oidc verifier: %v", err)
	}

	st := &stack{pool: pool, repos: postgres.NewRepos(pool), idp: idp, verifier: verifier}
	st.crlPath = filepath.Join(t.TempDir(), "cache", "crl.der")
	var handler http.Handler
	st.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(st.srv.Close)
	st.app = app.New(app.Config{
		ExternalURL:       st.srv.URL,
		OIDCIssuer:        idp.issuer(),
		OIDCClientID:      clientID,
		CRLCachePath:      st.crlPath,
		ARIExplanationURL: "https://docs.example/renew",
	}, app.Deps{
		Pool:      pool,
		CA:        gw,
		Verifier:  verifier,
		Validator: service.StubChallengeValidator{},
	})
	handler = st.app.Handler()
	return st
}

// newAccount runs SSO → EAB → newAccount for the subject.
func (st *stack) newAccount(t *testing.T, ctx context.Context, subject string) (*acme.Client, string, *ecdsa.PrivateKey) {
	t.Helper()
	eab := mintEAB(t, st.srv.URL, st.idp.mint(t, subject, clientID), "tier1", http.StatusOK)
	hmacKey, err := base64.RawURLEncoding.DecodeString(eab["hmac_key"])
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cl := &acme.Client{Key: key, DirectoryURL: eab["directory"]}
	acct, err := cl.Register(ctx, &acme.Account{
		ExternalAccountBinding: &acme.ExternalAccountBinding{KID: eab["key_id"], Key: hmacKey},
	}, acme.AcceptTOS)
	if err != nil {
		t.Fatalf("Register(%s): %v", subject, err)
	}
	return cl, acct.URI, key
}

// orderCert runs newOrder → challenge → finalize on an existing account and
// returns the issued leaf.
func orderCert(t *testing.T, ctx context.Context, cl *acme.Client, hwSerial string) (*x509.Certificate, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	order, err := cl.AuthorizeOrder(ctx, []acme.AuthzID{{Type: hardwareType, Value: hwSerial}})
	if err != nil {
		t.Fatalf("AuthorizeOrder: %v", err)
	}
	authz, err := cl.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatalf("GetAuthorization: %v", err)
	}
	if _, err = cl.Accept(ctx, authz.Challenges[0]); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if _, err = cl.WaitAuthorization(ctx, authz.URI); err != nil {
		t.Fatalf("WaitAuthorization: %v", err)
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "ignored"},
	}, certKey)
	if err != nil {
		t.Fatal(err)
	}
	ders, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		t.Fatalf("CreateOrderCert: %v", err)
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf, ders[0], certKey
}

func (st *stack) enroll(t *testing.T, ctx context.Context, subject, hwSerial string) *enrolled {
	t.Helper()
	cl, uri, key := st.newAccount(t, ctx, subject)
	leaf, der, certKey := orderCert(t, ctx, cl, hwSerial)
	return &enrolled{subject: subject, client: cl, acctURI: uri, acctKey: key, certKey: certKey, leaf: leaf, der: der}
}

// indexSerial is OpenBao's colon-hex rendering of the leaf serial, the
// certificate index key.
func indexSerial(leaf *x509.Certificate) string {
	h := hex.EncodeToString(leaf.SerialNumber.Bytes())
	parts := make([]string, 0, len(h)/2)
	for i := 0; i+1 < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func (st *stack) indexRow(t *testing.T, ctx context.Context, leaf *x509.Certificate) domain.Certificate {
	t.Helper()
	c, err := st.repos.Certificates.Get(ctx, indexSerial(leaf))
	if err != nil {
		t.Fatalf("index row for %s: %v", indexSerial(leaf), err)
	}
	return c
}

// staticNonce feeds one server nonce to a go-jose signer.
type staticNonce string

func (n staticNonce) Nonce() (string, error) { return string(n), nil }

// acmePost sends a raw ACME JWS: kid-authenticated when kid is set, jwk-
// authenticated otherwise. It exists for the cases x/crypto/acme papers
// over (alreadyRevoked is swallowed, the account URL has no direct method).
func (st *stack) acmePost(t *testing.T, key crypto.Signer, kid, url string, payload []byte) (int, map[string]any) {
	t.Helper()
	nonceResp, err := http.Head(st.srv.URL + "/acme/tier1/new-nonce")
	if err != nil {
		t.Fatal(err)
	}
	_ = nonceResp.Body.Close()
	opts := &jose.SignerOptions{NonceSource: staticNonce(nonceResp.Header.Get("Replay-Nonce")), EmbedJWK: kid == ""}
	opts.WithHeader("url", url)
	signingKey := any(key)
	if kid != "" {
		signingKey = &jose.JSONWebKey{Key: key, KeyID: kid}
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signingKey}, opts)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	// go-jose omits an empty payload member, but RFC 8555 §6.3 POST-as-GET
	// is the flattened JSON form with "payload": "" (what x/crypto sends).
	// The signing input is unchanged, so the signature stays valid.
	var flattened map[string]any
	if err = json.Unmarshal([]byte(jws.FullSerialize()), &flattened); err != nil {
		t.Fatal(err)
	}
	if _, ok := flattened["payload"]; !ok {
		flattened["payload"] = ""
	}
	serialized, err := json.Marshal(flattened)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(serialized))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	var decoded map[string]any
	if len(body) > 0 {
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatalf("response %d is not JSON: %s", resp.StatusCode, body)
		}
	}
	return resp.StatusCode, decoded
}

// portal calls a Bearer-authenticated portal route as subject.
func (st *stack) portal(t *testing.T, method, path, subject, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, st.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+st.idp.mint(t, subject, clientID))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

// ariWindow fetches renewal information for the leaf.
func (st *stack) ariWindow(t *testing.T, leaf *x509.Certificate) (time.Time, time.Time, http.Header) {
	t.Helper()
	id, err := ari.FromCertificate(leaf)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(st.srv.URL + "/acme/tier1/renewal-info/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renewal-info status %d", resp.StatusCode)
	}
	// RFC 9773 §4.2 members are camelCase; decode by name.
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["explanationURL"] != "https://docs.example/renew" {
		t.Errorf("explanationURL = %v", body["explanationURL"])
	}
	window, _ := body["suggestedWindow"].(map[string]any)
	parse := func(k string) time.Time {
		s, _ := window[k].(string)
		ts, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatalf("suggestedWindow.%s = %v: %v", k, window[k], err)
		}
		return ts
	}
	return parse("start"), parse("end"), resp.Header
}

// problemType extracts the ACME problem type from an x/crypto/acme error.
func problemType(t *testing.T, err error) string {
	t.Helper()
	var ae *acme.Error
	if !errors.As(err, &ae) {
		t.Fatalf("error %v is not an ACME problem", err)
	}
	return ae.ProblemType
}

func TestLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: needs a container runtime")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	st := startStack(t, ctx)

	alice := st.enroll(t, ctx, "alice", "tpm-alice")
	bob := st.enroll(t, ctx, "bob", "tpm-bob")

	// Renewal: a "restarted agent" with the persisted account key and kid,
	// no EAB, no SSO (docs §5).
	renewer := &acme.Client{Key: alice.acctKey, DirectoryURL: st.srv.URL + tier1Dir, KID: acme.KeyID(alice.acctURI)}
	a2Leaf, a2DER, a2Key := orderCert(t, ctx, renewer, "tpm-alice")
	a2 := &enrolled{subject: "alice", client: renewer, acctURI: alice.acctURI, acctKey: alice.acctKey, certKey: a2Key, leaf: a2Leaf, der: a2DER}
	a3Leaf, _, _ := orderCert(t, ctx, alice.client, "tpm-alice")
	a4Leaf, _, _ := orderCert(t, ctx, alice.client, "tpm-alice")
	a5Leaf, _, _ := orderCert(t, ctx, alice.client, "tpm-alice")

	t.Run("renewal reuses the account and indexes lifecycle fields", func(t *testing.T) {
		r1, r2 := st.indexRow(t, ctx, alice.leaf), st.indexRow(t, ctx, a2Leaf)
		if r1.Serial == r2.Serial {
			t.Fatal("renewal reused the serial")
		}
		if r1.AccountID == "" || r1.AccountID != r2.AccountID {
			t.Fatalf("account ids %q / %q: want equal and set", r1.AccountID, r2.AccountID)
		}
		wantID, _ := ari.FromCertificate(a2Leaf)
		if r2.ARICertID != wantID {
			t.Fatalf("ari id %q, want %q", r2.ARICertID, wantID)
		}
		if !r2.NotBefore.Equal(a2Leaf.NotBefore) || !r2.NotAfter.Equal(a2Leaf.NotAfter) || r2.IssuedAt.IsZero() {
			t.Fatalf("validity (%s, %s, issued %s) != leaf (%s, %s)",
				r2.NotBefore, r2.NotAfter, r2.IssuedAt, a2Leaf.NotBefore, a2Leaf.NotAfter)
		}
		if r2.Status != domain.CertActive || r2.Subject != "alice" {
			t.Fatalf("row %+v", r2)
		}
	})

	t.Run("ari for a live certificate", func(t *testing.T) {
		start, end, hdr := st.ariWindow(t, a3Leaf)
		if start.Before(a3Leaf.NotBefore) || !start.Before(end) || end.After(a3Leaf.NotAfter) {
			t.Fatalf("window [%s, %s] outside validity [%s, %s]", start, end, a3Leaf.NotBefore, a3Leaf.NotAfter)
		}
		if hdr.Get("Retry-After") == "" {
			t.Error("no Retry-After")
		}
	})

	t.Run("revokeCert with kid", func(t *testing.T) {
		if err := alice.client.RevokeCert(ctx, nil, alice.der, acme.CRLReasonKeyCompromise); err != nil {
			t.Fatalf("RevokeCert: %v", err)
		}
		row := st.indexRow(t, ctx, alice.leaf)
		if row.Status != domain.CertRevoked || row.ReasonCode != domain.ReasonKeyCompromise || row.RevokedAt == nil {
			t.Fatalf("row after revoke: %+v", row)
		}
		start, end, _ := st.ariWindow(t, alice.leaf)
		if end.After(time.Now()) || !start.Before(end) {
			t.Fatalf("revoked window [%s, %s] is not immediate", start, end)
		}
	})

	var crlDER []byte
	t.Run("crl distribution point", func(t *testing.T) {
		if err := st.app.RefreshCRL(ctx); err != nil {
			t.Fatalf("RefreshCRL: %v", err)
		}
		resp, err := http.Get(st.srv.URL + "/crl")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		crlDER, _ = io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pkix-crl" {
			t.Fatalf("status %d, content-type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if resp.Header.Get("Last-Modified") == "" || resp.Header.Get("ETag") == "" {
			t.Fatalf("headers: %v", resp.Header)
		}
		sum := sha256.Sum256(crlDER)
		if resp.Header.Get("ETag") != `"`+hex.EncodeToString(sum[:])+`"` {
			t.Errorf("ETag %q is not the sha256 of the body", resp.Header.Get("ETag"))
		}
		list, err := x509.ParseRevocationList(crlDER)
		if err != nil {
			t.Fatalf("CRL parse: %v", err)
		}
		// OpenBao's colon-hex serial and the leaf's *big.Int must agree.
		row := st.indexRow(t, ctx, alice.leaf)
		if strings.ReplaceAll(row.Serial, ":", "") != hex.EncodeToString(alice.leaf.SerialNumber.Bytes()) {
			t.Fatalf("index serial %q != leaf serial %x", row.Serial, alice.leaf.SerialNumber)
		}
		found := false
		for _, e := range list.RevokedCertificateEntries {
			found = found || e.SerialNumber.Cmp(alice.leaf.SerialNumber) == 0
		}
		if !found {
			t.Fatalf("CRL does not list %s", row.Serial)
		}

		req, _ := http.NewRequest(http.MethodGet, st.srv.URL+"/crl.der", http.NoBody)
		req.Header.Set("If-None-Match", resp.Header.Get("ETag"))
		again, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = again.Body.Close()
		if again.StatusCode != http.StatusNotModified {
			t.Errorf("If-None-Match status %d, want 304", again.StatusCode)
		}
	})

	t.Run("revokeCert rejections", func(t *testing.T) {
		revokeURL := st.srv.URL + "/acme/tier1/revoke-cert"
		payload := func(der []byte, reason int) []byte {
			b, _ := json.Marshal(map[string]any{"certificate": base64.RawURLEncoding.EncodeToString(der), "reason": reason})
			return b
		}
		status, body := st.acmePost(t, alice.acctKey, alice.acctURI, revokeURL, payload(alice.der, 0))
		if status != http.StatusBadRequest || body["type"] != acmeErr+"alreadyRevoked" {
			t.Errorf("second revoke: %d %v, want alreadyRevoked", status, body)
		}
		if err := bob.client.RevokeCert(ctx, nil, a2.der, acme.CRLReasonUnspecified); problemType(t, err) != acmeErr+"unauthorized" {
			t.Errorf("bob revoking alice's cert: %v, want unauthorized", err)
		}
		randomKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err := bob.client.RevokeCert(ctx, randomKey, a2.der, acme.CRLReasonUnspecified); problemType(t, err) != acmeErr+"unauthorized" {
			t.Errorf("random jwk: %v, want unauthorized", err)
		}
		status, body = st.acmePost(t, alice.acctKey, alice.acctURI, revokeURL, payload(a2.der, int(domain.ReasonCACompromise)))
		if status != http.StatusBadRequest || body["type"] != acmeErr+"badRevocationReason" {
			t.Errorf("reason cACompromise: %d %v, want badRevocationReason", status, body)
		}
		if st.indexRow(t, ctx, a2Leaf).Status != domain.CertActive {
			t.Fatal("a rejected request revoked the certificate")
		}
	})

	t.Run("revokeCert with the certificate key", func(t *testing.T) {
		if err := bob.client.RevokeCert(ctx, a2.certKey, a2.der, acme.CRLReasonSuperseded); err != nil {
			t.Fatalf("RevokeCert(jwk): %v", err)
		}
		if row := st.indexRow(t, ctx, a2Leaf); row.Status != domain.CertRevoked || row.ReasonCode != domain.ReasonSuperseded {
			t.Fatalf("row %+v", row)
		}
	})

	t.Run("portal lists the subject's certificates", func(t *testing.T) {
		status, body := st.portal(t, http.MethodGet, "/portal/certificates", "alice", "")
		if status != http.StatusOK {
			t.Fatalf("status %d: %s", status, body)
		}
		var rows []struct {
			Serial    string    `json:"serial"`
			Subject   string    `json:"subject"`
			Status    string    `json:"status"`
			ARICertID string    `json:"ari_cert_id"`
			NotAfter  time.Time `json:"not_after"`
		}
		if err := json.Unmarshal(body, &rows); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{
			indexSerial(alice.leaf): "revoked", indexSerial(a2Leaf): "revoked",
			indexSerial(a3Leaf): "active", indexSerial(a4Leaf): "active", indexSerial(a5Leaf): "active",
		}
		if len(rows) != len(want) {
			t.Fatalf("%d rows, want %d: %s", len(rows), len(want), body)
		}
		for _, r := range rows {
			if r.Subject != "alice" || want[r.Serial] != r.Status || r.ARICertID == "" || r.NotAfter.IsZero() {
				t.Errorf("row %+v, want status %q", r, want[r.Serial])
			}
		}
		status, body = st.portal(t, http.MethodGet, "/portal/certificates", "bob", "")
		if err := json.Unmarshal(body, &rows); err != nil || status != http.StatusOK || len(rows) != 1 || rows[0].Serial != indexSerial(bob.leaf) {
			t.Fatalf("bob: %d %s", status, body)
		}
		if status, _ := st.portal(t, http.MethodGet, "/portal/certificates", "", ""); status != http.StatusUnauthorized {
			t.Errorf("empty subject token accepted: %d", status)
		}
		// A token minted for another relying party is not ours to honor.
		req, _ := http.NewRequest(http.MethodGet, st.srv.URL+"/portal/certificates", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+st.idp.mint(t, "alice", "some-other-app"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("token for another audience accepted: %d", resp.StatusCode)
		}
	})

	charlie := st.enroll(t, ctx, "charlie", "tpm-charlie")
	t.Run("revoke by device", func(t *testing.T) {
		for _, d := range [][2]string{{"dev-alice", "alice"}, {"dev-charlie", "charlie"}} {
			if _, err := st.pool.Exec(ctx, `INSERT INTO devices (id, owner_subject, platform, attestation_format)
				VALUES ($1, $2, 'linux', 'tpm')`, d[0], d[1]); err != nil {
				t.Fatal(err)
			}
		}
		bind := func(device string, leaves ...*x509.Certificate) {
			for _, l := range leaves {
				if _, err := st.pool.Exec(ctx, `UPDATE certificates SET device_id = $1 WHERE serial = $2`,
					device, indexSerial(l)); err != nil {
					t.Fatal(err)
				}
			}
		}
		bind("dev-alice", a4Leaf, a5Leaf)
		bind("dev-charlie", charlie.leaf)

		if status, _ := st.portal(t, http.MethodPost, "/portal/devices/dev-alice/revoke", "bob", `{"reason":1}`); status != http.StatusForbidden {
			t.Errorf("bob revoking alice's device: %d, want 403", status)
		}
		if status, _ := st.portal(t, http.MethodPost, "/portal/devices/nope/revoke", "alice", ""); status != http.StatusNotFound {
			t.Errorf("unknown device: %d, want 404", status)
		}
		status, body := st.portal(t, http.MethodPost, "/portal/devices/dev-alice/revoke", "alice", `{"reason":1}`)
		if status != http.StatusOK {
			t.Fatalf("device revoke: %d %s", status, body)
		}
		var out struct {
			Revoked []string `json:"revoked"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		slices.Sort(out.Revoked)
		want := []string{indexSerial(a4Leaf), indexSerial(a5Leaf)}
		slices.Sort(want)
		if !slices.Equal(out.Revoked, want) {
			t.Fatalf("revoked %v, want %v", out.Revoked, want)
		}
		for _, l := range []*x509.Certificate{a4Leaf, a5Leaf} {
			if row := st.indexRow(t, ctx, l); row.Status != domain.CertRevoked || row.ReasonCode != domain.ReasonKeyCompromise {
				t.Errorf("%s: %+v", row.Serial, row)
			}
		}
		if st.indexRow(t, ctx, a3Leaf).Status != domain.CertActive {
			t.Error("a certificate off the device was revoked")
		}
		// alice's account also holds certificates off the device: it survives.
		if _, err := alice.client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: hardwareType, Value: "tpm-alice"}}); err != nil {
			t.Errorf("alice's account after device revoke: %v", err)
		}

		// charlie only ever enrolled through dev-charlie: certificate and
		// account go together (docs §5).
		status, body = st.portal(t, http.MethodPost, "/portal/devices/dev-charlie/revoke", "charlie", "")
		if status != http.StatusOK || !strings.Contains(string(body), indexSerial(charlie.leaf)) {
			t.Fatalf("charlie device revoke: %d %s", status, body)
		}
		_, err := charlie.client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: hardwareType, Value: "tpm-charlie"}})
		if problemType(t, err) != acmeErr+"unauthorized" {
			t.Errorf("charlie's account after losing its only device: %v, want unauthorized", err)
		}
	})

	t.Run("portal self-revoke", func(t *testing.T) {
		path := "/portal/certificates/" + indexSerial(a3Leaf) + "/revoke"
		if status, body := st.portal(t, http.MethodPost, path, "bob", ""); status != http.StatusForbidden {
			t.Errorf("bob revoking alice's cert: %d %s", status, body)
		}
		status, body := st.portal(t, http.MethodPost, path, "alice", `{"reason":5}`)
		if status != http.StatusOK || !strings.Contains(string(body), `"status":"revoked"`) {
			t.Fatalf("self-revoke: %d %s", status, body)
		}
		if row := st.indexRow(t, ctx, a3Leaf); row.Status != domain.CertRevoked || row.ReasonCode != domain.ReasonCessationOfOperation {
			t.Fatalf("row %+v", row)
		}
		if status, _ := st.portal(t, http.MethodPost, path, "alice", ""); status != http.StatusConflict {
			t.Errorf("second self-revoke: %d, want 409", status)
		}
		if status, _ := st.portal(t, http.MethodPost, "/portal/certificates/00:11/revoke", "alice", ""); status != http.StatusNotFound {
			t.Errorf("unknown serial: %d, want 404", status)
		}
		if status, _ := st.portal(t, http.MethodPost, "/portal/certificates/"+indexSerial(bob.leaf)+"/revoke", "alice", `{"reason":2}`); status != http.StatusForbidden {
			t.Errorf("foreign cert with bad reason: %d, want 403 (ownership first)", status)
		}
	})

	t.Run("account deactivation", func(t *testing.T) {
		status, body := st.acmePost(t, alice.acctKey, alice.acctURI, alice.acctURI, nil)
		if status != http.StatusOK || body["status"] != "valid" {
			t.Fatalf("POST-as-GET account: %d %v", status, body)
		}
		if s, b := st.acmePost(t, bob.acctKey, bob.acctURI, alice.acctURI, nil); s != http.StatusUnauthorized {
			t.Errorf("bob reading alice's account: %d %v", s, b)
		}
		if err := alice.client.DeactivateReg(ctx); err != nil {
			t.Fatalf("DeactivateReg: %v", err)
		}
		status, body = st.acmePost(t, alice.acctKey, alice.acctURI, alice.acctURI, nil)
		if status != http.StatusUnauthorized || body["type"] != acmeErr+"unauthorized" {
			t.Errorf("deactivated account POST-as-GET: %d %v, want unauthorized", status, body)
		}
		_, err := alice.client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: hardwareType, Value: "tpm-alice"}})
		if problemType(t, err) != acmeErr+"unauthorized" {
			t.Errorf("newOrder after deactivation: %v, want unauthorized", err)
		}
		acc, err := st.repos.Accounts.Get(ctx, strings.TrimPrefix(alice.acctURI, st.srv.URL+"/acme/tier1/account/"))
		if err != nil || acc.Status != domain.AccountDeactivated {
			t.Errorf("account row %+v (%v), want deactivated", acc, err)
		}
	})

	t.Run("crl cache survives a CA outage", func(t *testing.T) {
		if err := st.app.RefreshCRL(ctx); err != nil {
			t.Fatal(err)
		}
		resp, err := http.Get(st.srv.URL + "/crl")
		if err != nil {
			t.Fatal(err)
		}
		latest, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if bytes.Equal(latest, crlDER) {
			t.Fatal("CRL did not change after further revocations")
		}

		restarted := app.New(app.Config{ExternalURL: st.srv.URL, CRLCachePath: st.crlPath}, app.Deps{
			Pool:      st.pool,
			CA:        deadCA{},
			Verifier:  st.verifier,
			Validator: service.StubChallengeValidator{},
		})
		if err := restarted.RefreshCRL(ctx); err == nil {
			t.Fatal("refresh against a dead CA succeeded")
		}
		rec := httptest.NewRecorder()
		restarted.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/crl", http.NoBody))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), latest) {
			t.Fatalf("restarted RA served %d / %d bytes, want the cached %d-byte CRL", rec.Code, rec.Body.Len(), len(latest))
		}
	})
}

// deadCA is a CA gateway that is down.
type deadCA struct{}

func (deadCA) Sign(context.Context, port.SignRequest) (port.IssuedCert, error) {
	return port.IssuedCert{}, errors.New("ca down")
}

func (deadCA) Certificate(context.Context, string) ([]byte, error) { return nil, errors.New("ca down") }

func (deadCA) CAChain(context.Context) ([]byte, error) { return nil, errors.New("ca down") }

func (deadCA) Revoke(context.Context, string) (time.Time, error) {
	return time.Time{}, errors.New("ca down")
}

func (deadCA) CRL(context.Context) ([]byte, error) { return nil, errors.New("ca down") }
