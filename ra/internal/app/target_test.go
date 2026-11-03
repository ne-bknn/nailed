package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/management-server/control/human"
	controlstore "gitcode.cdek.tech/security/network/openvpn/management-server/control/postgres"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/enrollment"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/signerclient"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ne-bknn/nailed/enroll"
	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/adapter/control"
	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/adapter/truststore"
	"github.com/ne-bknn/nailed/ra/internal/app"
	"github.com/ne-bknn/nailed/ra/internal/testutil"
	"github.com/ne-bknn/nailed/ra/internal/testutil/fakeapple"
	"github.com/ne-bknn/nailed/ra/migrations"
	"github.com/ne-bknn/nailed/signerd"
)

type targetAttester struct {
	ca     *fakeapple.CA
	appKey *ecdsa.PrivateKey
	spki   []byte
}

func (a targetAttester) Attest(_ context.Context, keyAuthorization string) (attobj.ChallengeResponse, error) {
	response, e := a.ca.Attest(fakeapple.Request{AppKey: a.appKey, AppID: appleAppID, KeyAuthorization: keyAuthorization, SESPKI: a.spki})
	if e != nil {
		return attobj.ChallengeResponse{}, e
	}
	return attobj.NewChallengeResponse(response.AttObj, a.spki, response.Assertion), nil
}

func TestTargetControlSignerEnrollment(t *testing.T) {
	if testing.Short() {
		t.Skip("Testcontainers integration")
	}
	dsn := testutil.StartPostgres(t, t.Context())
	connection, e := pgx.Connect(t.Context(), dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = connection.Close(t.Context()) }()
	for _, database := range []string{"control", "signer"} {
		if _, e = connection.Exec(t.Context(), "CREATE DATABASE "+database); e != nil {
			t.Fatal(e)
		}
	}
	databaseDSN := func(database string) string { u, _ := url.Parse(dsn); u.Path = "/" + database; return u.String() }
	controlDB, e := controlstore.Open(t.Context(), databaseDSN("control"), true)
	if e != nil {
		t.Fatal(e)
	}
	defer controlDB.Close()
	signerDB, e := signerd.Open(t.Context(), databaseDSN("signer"), true)
	if e != nil {
		t.Fatal(e)
	}
	defer signerDB.Close()
	base := t.TempDir()
	options := signerd.BootstrapOptions{Directory: filepath.Join(base, "online"), OfflineDirectory: filepath.Join(base, "offline"), Installation: "test", SignerHosts: []string{"127.0.0.1"}, Gateways: []string{"gateway"}}
	if e = signerd.Bootstrap(t.Context(), signerDB, options); e != nil {
		t.Fatal(e)
	}
	engine, e := signerd.LoadEngine(t.Context(), signerDB, options.Directory, signerd.Limits{})
	if e != nil {
		t.Fatal(e)
	}
	roots, lists, e := signerclient.Trust(options.Directory)
	if e != nil {
		t.Fatal(e)
	}
	signerCert, e := signerclient.ServiceCertificate(filepath.Join(options.Directory, "services", "signer"))
	if e != nil {
		t.Fatal(e)
	}
	signerHandler, e := engine.Handler(signerd.HandlerConfig{ControlIdentities: []string{"spiffe://test/service/control/primary"}, CRLs: lists})
	if e != nil {
		t.Fatal(e)
	}
	signerServer := httptest.NewUnstartedServer(signerHandler)
	signerServer.TLS = mtls.ServerTLS(signerCert, roots)
	signerServer.StartTLS()
	defer signerServer.Close()
	controlRuntime, e := signerclient.OpenService(options.Directory, filepath.Join(options.Directory, "services", "control"), signerServer.URL, "spiffe://test/service/signer/primary")
	if e != nil {
		t.Fatal(e)
	}
	if e = controlDB.RegisterGateway(t.Context(), controlstore.Gateway{ID: "gateway", Subnet: "10.50.0.0/24", FirstIP: "10.50.0.10", LastIP: "10.50.0.20"}); e != nil {
		t.Fatal(e)
	}
	humans := &human.Service{Store: controlDB, Installation: "test", AllowedRAs: map[string]bool{"spiffe://test/service/ra/primary": true}, Signer: human.RuntimeSigner{Runtime: controlRuntime}}
	management := http.NewServeMux()
	management.Handle("/api/v1/enrollment/", humans.RAHandler(lists))
	management.Handle("/api/", humans.CLIHandler(lists))
	controlServer := httptest.NewUnstartedServer(management)
	controlServer.TLS = mtls.ServerTLS(controlRuntime.Certificate(), roots)
	controlServer.StartTLS()
	defer controlServer.Close()
	raRuntime, e := signerclient.OpenService(options.Directory, filepath.Join(options.Directory, "services", "ra"), signerServer.URL, "spiffe://test/service/signer/primary")
	if e != nil {
		t.Fatal(e)
	}
	authority := &control.Client{URL: controlServer.URL, Identity: "spiffe://test/service/control/primary", Runtime: raRuntime}
	// Authentication crypto/state is covered by the real Keycloak and passkey suites.
	// This fixture seeds a completed factor transaction to isolate cross-service issuance.
	issuer := "https://id.example"
	invite, e := controlDB.ProvisionInvitation(t.Context(), controlstore.Invitation{Issuer: issuer, Subject: "alice", Operation: "enroll", TTL: time.Hour})
	if e != nil {
		t.Fatal(e)
	}
	pending, e := controlDB.PendingHuman(t.Context(), issuer, "alice", nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = controlDB.ClaimInvitation(t.Context(), pending, invite); e != nil {
		t.Fatal(e)
	}
	if e = controlDB.Ceremony(t.Context(), pending, "register-totp", func(controlstore.HumanSession, []controlstore.Factor) ([]byte, error) { return []byte("{}"), nil }); e != nil {
		t.Fatal(e)
	}
	session, e := controlDB.FinishHuman(t.Context(), pending, func(controlstore.HumanSession, []controlstore.Factor) (controlstore.Factor, error) {
		return controlstore.Factor{Kind: "totp", Ciphertext: []byte("fixture"), KeyID: "test"}, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	exerciseHumanCredential(t, humans, session, controlServer.URL, roots, lists)
	if _, e = postgres.Migrate(t.Context(), connection, migrations.FS); e != nil {
		t.Fatal(e)
	}
	pool, e := pgxpool.New(t.Context(), dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	apple, e := fakeapple.NewCA()
	if e != nil {
		t.Fatal(e)
	}
	rootFile := filepath.Join(base, "apple.pem")
	if e = os.WriteFile(rootFile, apple.RootPEM(), 0o600); e != nil {
		t.Fatal(e)
	}
	trust, e := truststore.Load(truststore.Config{AppleRoot: rootFile})
	if e != nil {
		t.Fatal(e)
	}
	ra := httptest.NewUnstartedServer(nil)
	raURL := "http://" + ra.Listener.Addr().String()
	application := app.New(app.Config{ExternalURL: raURL, ControlURL: "https://portal.example", GatewayID: "gateway", RAID: "primary", AppleAppID: appleAppID}, app.Deps{Pool: pool, CA: authority, Verifier: authority, Authority: authority, TrustStore: trust})
	ra.Config.Handler = application.Handler()
	ra.Start()
	defer ra.Close()
	deviceKey, _ := pki.NewKey()
	csr, _ := pki.NewCSR(deviceKey)
	parsed, _ := x509.ParseCertificateRequest(csr)
	accountKey, _ := pki.NewKey()
	accountHash, _ := testutil.Thumbprint(accountKey.Public())
	grantID, grant, e := controlDB.StartEnrollment(t.Context(), enrollment.Start{GatewayID: "gateway", RAID: "primary", KeyHash: pki.Fingerprint(parsed.RawSubjectPublicKeyInfo), AccountHash: accountHash})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = authority.Verify(t.Context(), grant); e == nil {
		t.Fatal("unapproved grant accepted")
	}
	if e = controlDB.ApproveEnrollment(t.Context(), session, grantID); e != nil {
		t.Fatal(e)
	}
	// Old OIDC and arbitrary bearer headers cannot reach target EAB/TPM endpoints.
	for _, path := range []string{"/portal/eab", "/portal/devices/tpm/register", "/portal/devices/tpm/register/missing/activate"} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, ra.URL+path, strings.NewReader(`{"tier":"tier1"}`))
		req.Header.Set("Authorization", "Bearer oidc-token")
		response, requestErr := ra.Client().Do(req)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("OIDC bypass %s: %d", path, response.StatusCode)
		}
	}
	eab, e := enroll.MintEAB(t.Context(), ra.Client(), ra.URL, "enrollment:"+grant, "tier1")
	if e != nil {
		t.Fatal(e)
	}
	appKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	appID, _ := attobj.AppleKeyID(&appKey.PublicKey)
	input := enroll.Input{HTTPClient: ra.Client(), Directory: eab.Directory, EAB: &eab, AccountKey: accountKey, HardwareModule: attobj.AppleIdentifier(appID), Attester: targetAttester{apple, appKey, parsed.RawSubjectPublicKeyInfo}, NewCSR: func() ([]byte, error) { return csr, nil }}
	issued, e := enroll.Enroll(t.Context(), input)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(issued.DER[0])
	if e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(leaf.Subject.CommonName, "device-") {
		t.Fatalf("control identity missing: %s", leaf.Subject.CommonName)
	}
	input.EAB = nil
	input.AccountURL = issued.AccountURL
	renewed, e := enroll.Enroll(t.Context(), input)
	if e != nil {
		t.Fatalf("approved-key renewal: %v", e)
	}
	renewedLeaf, _ := x509.ParseCertificate(renewed.DER[0])
	if renewedLeaf.Subject.CommonName != leaf.Subject.CommonName {
		t.Fatal("renewal changed device")
	}
	// A persisted ACME account is not authority to introduce another key.
	replacement, _ := pki.NewKey()
	replacementCSR, _ := pki.NewCSR(replacement)
	replacementParsed, _ := x509.ParseCertificateRequest(replacementCSR)
	input.Attester = targetAttester{apple, appKey, replacementParsed.RawSubjectPublicKeyInfo}
	input.NewCSR = func() ([]byte, error) { return replacementCSR, nil }
	if _, e = enroll.Enroll(t.Context(), input); e == nil {
		t.Fatal("replacement key enrolled without MFA grant")
	}
	// The RA certificate cannot bypass control by calling the signer directly.
	raSigner, e := signerclient.NewClient(signerServer.URL, "spiffe://test/service/signer/primary", raRuntime.Certificate(), roots, lists)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = raSigner.Issue(t.Context(), signerclient.Request{RequestID: "bypass", Profile: signerclient.VPNClient, CSR: csr, CommonName: "attacker"}); e == nil {
		t.Fatal("RA bypassed control")
	}
}
