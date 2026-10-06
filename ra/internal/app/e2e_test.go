package app_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/acme"

	"github.com/ne-bknn/nailed/enroll/attobj"
	oidcadapter "github.com/ne-bknn/nailed/ra/internal/adapter/oidc"
	"github.com/ne-bknn/nailed/ra/internal/adapter/openbao"
	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/adapter/truststore"
	"github.com/ne-bknn/nailed/ra/internal/app"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
	"github.com/ne-bknn/nailed/ra/internal/testutil"
	"github.com/ne-bknn/nailed/ra/internal/testutil/fakeapple"
	"github.com/ne-bknn/nailed/ra/internal/testutil/tpmsim"
	"github.com/ne-bknn/nailed/ra/migrations"
)

// The e2e test runs the full PLAN.md §8 tier-1 flow against the composed app
// in STRICT attestation mode: fake IdP → portal EAB mint → TPM device
// registration (privacy CA against an in-process TPM simulator) → RFC 8555
// enrollment with a real device-attest-01 attestation → certificate signed
// by containerized OpenBao, issued to the key living in the simulator. The
// App Attest path runs against a synthetic Apple hierarchy, and a stub-mode
// app keeps the Phase 1 flow alive for the lifecycle tests.

const (
	tier1OID   = "1.3.6.1.4.1.64266.1.1"
	tier2OID   = "1.3.6.1.4.1.64266.1.2"
	clientID   = "nailed-ra"
	appleAppID = "TEAMID1234.test.nailed"
)

const problemBadAttestation = "urn:ietf:params:acme:error:badAttestationStatement"

func TestMain(m *testing.M) {
	if err := testutil.EnsureContainerEnv(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// env is the shared test environment: containers, fake IdP, simulator,
// synthetic roots, and the strict and stub apps.
type env struct {
	pool    *pgxpool.Pool
	rootPEM []byte
	idp     *fakeIDP
	sim     *tpmsim.Device
	vendor  *tpmsim.VendorCA
	apple   *fakeapple.CA
	// strict and stub are the two composed apps; they share the database.
	strict *httptest.Server
	stub   *httptest.Server
}

func TestEnrollmentE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: needs a container runtime")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	e := startEnv(t, ctx)

	// Agents bootstrap from /portal/config.
	cfgResp, err := http.Get(e.strict.URL + "/portal/config")
	if err != nil {
		t.Fatalf("portal config: %v", err)
	}
	var portalCfg map[string]string
	if err = json.NewDecoder(cfgResp.Body).Decode(&portalCfg); err != nil {
		t.Fatalf("portal config decode: %v", err)
	}
	_ = cfgResp.Body.Close()
	if portalCfg["issuer"] != e.idp.issuer() || portalCfg["client_id"] != clientID {
		t.Fatalf("portal config = %v, want issuer %s client %s", portalCfg, e.idp.issuer(), clientID)
	}

	t.Run("tpm", func(t *testing.T) { e.testTPM(t, ctx) })
	t.Run("apple", func(t *testing.T) { e.testApple(t, ctx) })
	t.Run("stub mode", func(t *testing.T) { e.testStub(t, ctx) })

	t.Run("eab is single-use", func(t *testing.T) {
		eab := mintEAB(t, e.strict.URL, e.idp.mint(t, "carol"), "tier1", http.StatusOK)
		hmacKey, err := base64.RawURLEncoding.DecodeString(eab["hmac_key"])
		if err != nil {
			t.Fatal(err)
		}
		for i := range 2 {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cl := &acme.Client{Key: key, DirectoryURL: eab["directory"]}
			_, err = cl.Register(ctx, &acme.Account{
				ExternalAccountBinding: &acme.ExternalAccountBinding{KID: eab["key_id"], Key: hmacKey},
			}, acme.AcceptTOS)
			if (i == 0) != (err == nil) {
				t.Fatalf("Register attempt %d: err = %v", i, err)
			}
		}
	})
	t.Run("portal rejects garbage token", func(t *testing.T) {
		mintEAB(t, e.strict.URL, "not-a-token", "tier1", http.StatusUnauthorized)
	})
	t.Run("tier2 not open yet", func(t *testing.T) {
		mintEAB(t, e.strict.URL, e.idp.mint(t, "alice"), "tier2", http.StatusForbidden)
	})
}

// testTPM is the Linux flow: register the simulator's AK through the
// privacy CA, then enroll with TPM2_Certify attestations.
func (e *env) testTPM(t *testing.T, ctx context.Context) {
	t.Helper()
	deviceID, hw := e.registerTPM(t, ctx, "alice")
	en := e.enroll(t, ctx, e.strict.URL, "alice")

	order, authz, chal, keyAuth := en.newOrder(t, ctx, hw)
	status, body := en.postChallenge(t, ctx, chal, e.tpmResponse(t, keyAuth))
	if status != http.StatusOK || body["status"] != "valid" {
		t.Fatalf("challenge: status %d body %v", status, body)
	}
	en.expectAuthz(t, ctx, authz, acme.StatusValid)

	// The CSR is signed inside the simulator; its CN is a decoy that must
	// not survive into the cert (PLAN.md §9).
	signer, err := e.sim.Signer()
	if err != nil {
		t.Fatal(err)
	}
	leaf, ders := en.finalize(t, ctx, order, signer)
	if leaf.Subject.CommonName != "alice" {
		t.Errorf("CN = %q, want alice (the SSO subject)", leaf.Subject.CommonName)
	}
	leafPub, err := e.sim.Leaf.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !keyEqual(leafPub, leaf.PublicKey) {
		t.Error("issued cert public key != simulator leaf key")
	}
	e.checkProfile(t, leaf, ders)
	if got := e.certDeviceID(t, ctx, leaf); got != deviceID {
		t.Errorf("certificates.device_id = %q, want %q", got, deviceID)
	}
	var serial, owner string
	if err := e.pool.QueryRow(ctx, `SELECT serial, owner_subject FROM devices WHERE id = $1`, deviceID).
		Scan(&serial, &owner); err != nil {
		t.Fatalf("devices row: %v", err)
	}
	if serial != hw.Serial || owner != "alice" {
		t.Errorf("devices row serial=%q owner=%q, want %q/alice", serial, owner, hw.Serial)
	}

	t.Run("renewal on the same account", func(t *testing.T) {
		order2, authz2, chal2, keyAuth2 := en.newOrder(t, ctx, hw)
		if st, b := en.postChallenge(t, ctx, chal2, e.tpmResponse(t, keyAuth2)); st != http.StatusOK {
			t.Fatalf("challenge: %d %v", st, b)
		}
		en.expectAuthz(t, ctx, authz2, acme.StatusValid)
		leaf2, _ := en.finalize(t, ctx, order2, signer)
		if !keyEqual(leafPub, leaf2.PublicKey) || leaf2.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			t.Error("renewal did not issue a fresh certificate to the same key")
		}
	})

	t.Run("replayed certInfo from a previous order", func(t *testing.T) {
		_, authz3, chal3, _ := en.newOrder(t, ctx, hw)
		en.expectRejected(t, ctx, chal3, authz3, e.tpmResponse(t, keyAuth))
	})

	t.Run("tampered statement", func(t *testing.T) {
		for _, field := range []string{"sig", "certInfo", "pubArea"} {
			_, a, c, ka := en.newOrder(t, ctx, hw)
			st := e.tpmStatement(t, ka)
			switch field {
			case "sig":
				st.Sig = flipByte(st.Sig)
			case "certInfo":
				st.CertInfo = flipByte(st.CertInfo)
			default:
				st.PubArea = flipByte(st.PubArea)
			}
			attObj, err := attobj.EncodeTPM(st)
			if err != nil {
				t.Fatal(err)
			}
			en.expectRejected(t, ctx, c, a, attobj.NewChallengeResponse(attObj, nil, nil))
		}
	})

	t.Run("unregistered ak", func(t *testing.T) {
		unknown := attobj.HardwareModule{Serial: strings.Repeat("ab", 32), HWType: attobj.OIDTPM}
		_, a, c, ka := en.newOrder(t, ctx, unknown)
		en.expectRejected(t, ctx, c, a, e.tpmResponse(t, ka))
	})

	t.Run("csr from a different key", func(t *testing.T) {
		order4, authz4, chal4, keyAuth4 := en.newOrder(t, ctx, hw)
		if st, b := en.postChallenge(t, ctx, chal4, e.tpmResponse(t, keyAuth4)); st != http.StatusOK {
			t.Fatalf("challenge: %d %v", st, b)
		}
		en.expectAuthz(t, ctx, authz4, acme.StatusValid)
		softKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, softKey)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = en.cl.CreateOrderCert(ctx, order4.FinalizeURL, csrDER, true)
		expectACMEError(t, err, "urn:ietf:params:acme:error:badCSR")
	})

	t.Run("malformed identifier at newOrder", func(t *testing.T) {
		for _, value := range []string{"serial/with/slashes", "abc/1.2.x", "abc/", "/1.2.3", "abc/3.4.5", ""} {
			_, err := en.cl.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "hardware-module", Value: value}})
			expectACMEError(t, err, "urn:ietf:params:acme:error:malformed")
		}
	})
}

// testStub keeps the Phase 1 pipeline: RA_ATTESTATION=stub accepts an empty
// challenge response and finalizes with any key.
func (e *env) testStub(t *testing.T, ctx context.Context) {
	t.Helper()
	en := e.enroll(t, ctx, e.stub.URL, "dave")
	order, authz, chal, _ := en.newOrder(t, ctx, attobj.HardwareModule{Serial: "stub-serial", HWType: attobj.OIDTPM})
	if _, err := en.cl.Accept(ctx, chal); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if _, err := en.cl.WaitAuthorization(ctx, authz.URI); err != nil {
		t.Fatalf("WaitAuthorization: %v", err)
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, ders := en.finalize(t, ctx, order, certKey)
	if !certKey.PublicKey.Equal(leaf.PublicKey) {
		t.Error("issued cert public key != CSR key")
	}
	e.checkProfile(t, leaf, ders)
	if got := e.certDeviceID(t, ctx, leaf); got != "" {
		t.Errorf("stub-issued certificate has device_id %q", got)
	}
}

// registerTPM drives docs/ATTESTATION.md §3 against the strict app with the
// simulator and returns the device id and hardware-module identifier.
func (e *env) registerTPM(t *testing.T, ctx context.Context, subject string) (string, attobj.HardwareModule) {
	t.Helper()
	idToken := e.idp.mint(t, subject)
	ekPub, err := e.sim.EK.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	ekCert, err := e.vendor.IssueEKCert(ekPub)
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		ID      string `json:"registration_id"`
		Blob    string `json:"credential_blob"`
		Secret  string `json:"encrypted_secret"`
		Expires string `json:"expires"`
	}
	portalPost(t, ctx, e.strict.URL+"/portal/devices/tpm/register", idToken, map[string]string{
		"platform": "linux",
		"ek_cert":  base64.RawURLEncoding.EncodeToString(ekCert),
		"ak_pub":   base64.RawURLEncoding.EncodeToString(e.sim.AK.PubArea),
	}, http.StatusOK, &reg)
	if _, perr := time.Parse(time.RFC3339, reg.Expires); perr != nil {
		t.Errorf("expires %q: %v", reg.Expires, perr)
	}
	blob, err := base64.RawURLEncoding.DecodeString(reg.Blob)
	if err != nil {
		t.Fatal(err)
	}
	encSecret, err := base64.RawURLEncoding.DecodeString(reg.Secret)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := e.sim.ActivateCredential(blob, encSecret)
	if err != nil {
		t.Fatalf("ActivateCredential: %v", err)
	}
	var act struct {
		DeviceID       string `json:"device_id"`
		HardwareModule string `json:"hardware_module"`
	}
	activateURL := e.strict.URL + "/portal/devices/tpm/register/" + reg.ID + "/activate"
	portalPost(t, ctx, activateURL, idToken, map[string]string{
		"secret": base64.RawURLEncoding.EncodeToString(secret),
	}, http.StatusOK, &act)
	hw, err := attobj.ParseHardwareModule(act.HardwareModule)
	if err != nil || hw != attobj.TPMIdentifier(e.sim.AK.PubArea) {
		t.Fatalf("hardware_module %q (%v), want %s", act.HardwareModule, err, attobj.TPMIdentifier(e.sim.AK.PubArea))
	}
	// Spent: a second activation is gone.
	portalPost(t, ctx, activateURL, idToken, map[string]string{
		"secret": base64.RawURLEncoding.EncodeToString(secret),
	}, http.StatusGone, nil)
	// An EK from an unknown vendor is refused.
	other, err := tpmsim.NewVendorCA("Unknown Vendor")
	if err != nil {
		t.Fatal(err)
	}
	foreignEK, err := other.IssueEKCert(ekPub)
	if err != nil {
		t.Fatal(err)
	}
	var problem map[string]string
	portalPost(t, ctx, e.strict.URL+"/portal/devices/tpm/register", idToken, map[string]string{
		"platform": "linux",
		"ek_cert":  base64.RawURLEncoding.EncodeToString(foreignEK),
		"ak_pub":   base64.RawURLEncoding.EncodeToString(e.sim.AK.PubArea),
	}, http.StatusForbidden, &problem)
	if problem["error"] != "untrusted_ek" {
		t.Errorf("foreign EK: %v, want untrusted_ek", problem)
	}
	return act.DeviceID, hw
}

// tpmStatement runs TPM2_Certify for a key authorization.
func (e *env) tpmStatement(t *testing.T, keyAuth string) *attobj.TPMStatement {
	t.Helper()
	certInfo, sig, err := e.sim.Certify(attobj.KeyAuthorizationHash(keyAuth))
	if err != nil {
		t.Fatalf("Certify: %v", err)
	}
	return &attobj.TPMStatement{
		Version: attobj.TPMVersion, Alg: attobj.AlgES256,
		Sig: sig, CertInfo: certInfo, PubArea: e.sim.Leaf.PubArea,
	}
}

// tpmResponse is the challenge payload for a key authorization.
func (e *env) tpmResponse(t *testing.T, keyAuth string) attobj.ChallengeResponse {
	t.Helper()
	attObj, err := attobj.EncodeTPM(e.tpmStatement(t, keyAuth))
	if err != nil {
		t.Fatal(err)
	}
	return attobj.NewChallengeResponse(attObj, nil, nil)
}

// enrolled is an ACME account on one of the apps.
type enrolled struct {
	cl   *acme.Client
	key  *ecdsa.PrivateKey
	acct *acme.Account
	jws  *testutil.ACMEClient
}

// enroll mints an EAB for the subject and registers a fresh account.
func (e *env) enroll(t *testing.T, ctx context.Context, base, subject string) *enrolled {
	t.Helper()
	eab := mintEAB(t, base, e.idp.mint(t, subject), "tier1", http.StatusOK)
	hmacKey, err := base64.RawURLEncoding.DecodeString(eab["hmac_key"])
	if err != nil {
		t.Fatalf("hmac_key decode: %v", err)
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
		t.Fatalf("Register: %v", err)
	}
	if acct.Status != acme.StatusValid {
		t.Fatalf("account status %q, want valid", acct.Status)
	}
	return &enrolled{
		cl: cl, key: key, acct: acct,
		jws: &testutil.ACMEClient{Key: key, KID: acct.URI, NewNonceURL: base + "/acme/tier1/new-nonce"},
	}
}

// newOrder creates an order for the identifier and returns its
// authorization, challenge and key authorization.
func (en *enrolled) newOrder(
	t *testing.T, ctx context.Context, hw attobj.HardwareModule,
) (*acme.Order, *acme.Authorization, *acme.Challenge, string) {
	t.Helper()
	order, err := en.cl.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "hardware-module", Value: hw.String()}})
	if err != nil {
		t.Fatalf("AuthorizeOrder: %v", err)
	}
	authz, err := en.cl.GetAuthorization(ctx, order.AuthzURLs[0])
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
	keyAuth, err := testutil.KeyAuthorization(chal.Token, &en.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return order, authz, chal, keyAuth
}

// postChallenge posts a challenge response and returns the status and
// decoded body.
func (en *enrolled) postChallenge(
	t *testing.T, ctx context.Context, chal *acme.Challenge, payload any,
) (int, map[string]any) {
	t.Helper()
	var body map[string]any
	status, err := en.jws.PostJSON(ctx, chal.URI, payload, &body)
	if err != nil {
		t.Fatalf("challenge POST: %v", err)
	}
	return status, body
}

// expectRejected posts payload and requires badAttestationStatement with a
// detail, and the authorization invalid.
func (en *enrolled) expectRejected(
	t *testing.T, ctx context.Context, chal *acme.Challenge, authz *acme.Authorization, payload any,
) {
	t.Helper()
	status, body := en.postChallenge(t, ctx, chal, payload)
	if status != http.StatusBadRequest || body["type"] != problemBadAttestation || body["detail"] == "" {
		t.Fatalf("challenge: status %d body %v, want 400 %s", status, body, problemBadAttestation)
	}
	en.expectAuthz(t, ctx, authz, acme.StatusInvalid)
}

func (en *enrolled) expectAuthz(t *testing.T, ctx context.Context, authz *acme.Authorization, want string) {
	t.Helper()
	got, err := en.cl.GetAuthorization(ctx, authz.URI)
	if err != nil {
		t.Fatalf("GetAuthorization: %v", err)
	}
	if got.Status != want {
		t.Fatalf("authorization status %q, want %q", got.Status, want)
	}
}

// finalize submits a CSR signed by signer and returns the parsed leaf plus
// the chain DERs.
func (en *enrolled) finalize(
	t *testing.T, ctx context.Context, order *acme.Order, signer any,
) (*x509.Certificate, [][]byte) {
	t.Helper()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "csr-injected-cn"},
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	ders, _, err := en.cl.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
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
	return leaf, ders
}

// checkProfile asserts the tier-1 profile and the chain to the test root.
func (e *env) checkProfile(t *testing.T, leaf *x509.Certificate, ders [][]byte) {
	t.Helper()
	checkProfile(t, e.rootPEM, leaf, ders)
}

// checkProfile asserts the tier-1 profile of leaf and that ders (leaf
// first) chains to rootPEM.
func checkProfile(t *testing.T, rootPEM []byte, leaf *x509.Certificate, ders [][]byte) {
	t.Helper()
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
}

// certDeviceID reads the index row of an issued certificate.
func (e *env) certDeviceID(t *testing.T, ctx context.Context, leaf *x509.Certificate) string {
	t.Helper()
	var deviceID *string
	if err := e.pool.QueryRow(ctx, `SELECT device_id FROM certificates WHERE serial = $1`,
		baoSerial(leaf.SerialNumber)).Scan(&deviceID); err != nil {
		t.Fatalf("certificates row for %s: %v", baoSerial(leaf.SerialNumber), err)
	}
	if deviceID == nil {
		return ""
	}
	return *deviceID
}

// baoSerial formats a serial the way OpenBao reports it: colon-separated
// lowercase hex bytes.
func baoSerial(n *big.Int) string {
	raw := hex.EncodeToString(n.Bytes())
	parts := make([]string, 0, len(raw)/2)
	for i := 0; i+2 <= len(raw); i += 2 {
		parts = append(parts, raw[i:i+2])
	}
	return strings.Join(parts, ":")
}

// keyEqual compares public keys through the crypto Equal contract.
func keyEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

func flipByte(b []byte) []byte {
	out := bytes.Clone(b)
	out[len(out)/2] ^= 0x01
	return out
}

// expectACMEError requires an acme.Error of the given problem type.
func expectACMEError(t *testing.T, err error, problemType string) {
	t.Helper()
	var ae *acme.Error
	if !errors.As(err, &ae) {
		t.Fatalf("err = %v, want acme.Error %s", err, problemType)
	}
	if ae.ProblemType != problemType {
		t.Fatalf("problem type %q (%s), want %s", ae.ProblemType, ae.Detail, problemType)
	}
}

// portalPost is a Bearer-authenticated JSON POST to the portal.
func portalPost(t *testing.T, ctx context.Context, endpoint, idToken string, payload any, wantStatus int, out any) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+idToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("portal request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != wantStatus {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s: status %d (%s), want %d", endpoint, resp.StatusCode, raw, wantStatus)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode %s response: %v", endpoint, err)
		}
	}
}

// startEnv brings up Postgres (migrated), OpenBao (PKI provisioned), the
// fake IdP, the TPM simulator with a vendor EK CA, a synthetic Apple
// hierarchy, and the strict + stub apps.
func startEnv(t *testing.T, ctx context.Context, management ...port.Management) *env {
	t.Helper()
	e := &env{}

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
	e.pool = pool

	baoAddr := testutil.StartOpenBao(t, ctx)
	bao := testutil.NewBaoClient(t, baoAddr, testutil.RootToken)
	e.rootPEM = testutil.SetupPKI(t, ctx, bao, map[string]string{"tier1": tier1OID, "tier2": tier2OID})
	gw := openbao.New(bao, "pki_int")

	e.idp = startFakeIDP(t)
	verifier, err := oidcadapter.New(ctx, e.idp.issuer(), clientID)
	if err != nil {
		t.Fatalf("oidc verifier: %v", err)
	}

	if e.sim, err = tpmsim.New(); err != nil {
		t.Fatalf("tpm simulator: %v", err)
	}
	t.Cleanup(func() { _ = e.sim.Close() })
	if e.vendor, err = tpmsim.NewVendorCA("nailed Test TPM Vendor"); err != nil {
		t.Fatal(err)
	}
	if e.apple, err = fakeapple.NewCA(); err != nil {
		t.Fatal(err)
	}
	// The trust store reads files, as it would from RA_ATTEST_*.
	dir := t.TempDir()
	tpmRoots := filepath.Join(dir, "tpm-roots.pem")
	appleRoot := filepath.Join(dir, "apple-root.pem")
	if werr := os.WriteFile(tpmRoots, e.vendor.PEM(), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if werr := os.WriteFile(appleRoot, e.apple.RootPEM(), 0o600); werr != nil {
		t.Fatal(werr)
	}
	store, err := truststore.Load(truststore.Config{TPMRoots: tpmRoots, AppleRoot: appleRoot})
	if err != nil {
		t.Fatalf("truststore: %v", err)
	}

	// A nil Validator selects the strict service.Attestation (as cmd/ra
	// does under RA_ATTESTATION=strict); the stub app passes the stub.
	strictDeps := app.Deps{Pool: pool, CA: gw, Verifier: verifier, TrustStore: store}
	if len(management) > 0 {
		strictDeps.Management = management[0]
	}
	stubDeps := strictDeps
	stubDeps.Validator = service.StubChallengeValidator{}
	e.strict = newServer(t, func(base string) http.Handler {
		return app.New(app.Config{
			ExternalURL: base, OIDCIssuer: e.idp.issuer(), OIDCClientID: clientID, AppleAppID: appleAppID,
		}, strictDeps).Handler()
	})
	e.stub = newServer(t, func(base string) http.Handler {
		return app.New(app.Config{
			ExternalURL: base, OIDCIssuer: e.idp.issuer(), OIDCClientID: clientID,
		}, stubDeps).Handler()
	})
	return e
}

// newServer starts an httptest server whose handler is built once the URL
// is known (the app needs its external URL before the listener exists).
func newServer(t *testing.T, build func(base string) http.Handler) *httptest.Server {
	t.Helper()
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	handler = build(srv.URL)
	return srv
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

// fakeIDP is a minimal OIDC issuer: discovery + JWKS + RS256-signed ID
// tokens, plus the authorization-code + PKCE endpoints a client's browser
// login walks through (enroll.Login): /auth redirects to the client's
// loopback redirect_uri with a code, /token exchanges the code for an ID
// token of the subject set by loginAs.
type fakeIDP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	signer jose.Signer

	mu      sync.Mutex
	subject string               // who the next browser login signs in as
	codes   map[string]authGrant // outstanding authorization codes
	issued  int                  // ID tokens handed out by the token endpoint
}

// authGrant is what /auth remembers about a code until /token redeems it.
type authGrant struct {
	subject   string
	challenge string // PKCE code_challenge (S256)
}

// loginAs sets the subject the authorization endpoint signs in.
func (f *fakeIDP) loginAs(subject string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subject = subject
}

// logins counts the browser logins completed at the token endpoint.
func (f *fakeIDP) logins() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issued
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

	idp := &fakeIDP{key: key, signer: signer, codes: map[string]authGrant{}}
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
	mux.HandleFunc("GET /auth", idp.authorize)
	mux.HandleFunc("POST /token", idp.token)
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func (f *fakeIDP) issuer() string { return f.srv.URL }

// authorize is the authorization endpoint: it checks the PKCE request the
// enroll module builds and sends the "browser" back to the client's
// loopback redirect_uri with a single-use code and the client's state.
func (f *fakeIDP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != clientID ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" {
		http.Error(w, "bad authorization request: "+r.URL.RawQuery, http.StatusBadRequest)
		return
	}
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || redirect.Path != "/callback" {
		// RFC 8252 §7.3: a native client redirects to a loopback address.
		http.Error(w, "redirect_uri is not a loopback callback: "+q.Get("redirect_uri"), http.StatusBadRequest)
		return
	}
	var raw [16]byte
	if _, err = rand.Read(raw[:]); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	code := hex.EncodeToString(raw[:])
	f.mu.Lock()
	f.codes[code] = authGrant{subject: f.subject, challenge: q.Get("code_challenge")}
	f.mu.Unlock()
	redirect.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	// The redirect target was validated above to be the client's own
	// loopback callback; that is the OAuth redirect, not an open one.
	w.Header().Set("Location", redirect.String())
	w.WriteHeader(http.StatusFound)
}

// token is the token endpoint: it redeems a code once, verifies the PKCE
// verifier against the challenge seen at /auth, and answers with an ID
// token for the subject that logged in.
func (f *fakeIDP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	grant, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code"))
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.PostForm.Get("grant_type") != "authorization_code", r.PostForm.Get("client_id") != clientID:
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request"})
		return
	case !ok, base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge:
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		return
	}
	idToken, err := f.signIDToken(grant.subject, clientID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	f.mu.Lock()
	f.issued++
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "token_type": "Bearer"})
}

// mint signs an ID token for the subject, addressed to the RA's client id.
func (f *fakeIDP) mint(t *testing.T, subject string) string {
	t.Helper()
	return f.mintFor(t, subject, clientID)
}

// mintFor signs an ID token for the subject addressed to an arbitrary
// audience, so tests can present a token meant for another relying party.
func (f *fakeIDP) mintFor(t *testing.T, subject, audience string) string {
	t.Helper()
	token, err := f.signIDToken(subject, audience)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// signIDToken is the signing behind mint/mintFor and the token endpoint.
func (f *fakeIDP) signIDToken(subject, audience string) (string, error) {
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
		return "", err
	}
	jws, err := f.signer.Sign(claims)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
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
