package signerd

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/signerclient"
)

func fixture(t *testing.T) (*Engine, BootstrapOptions, string) {
	t.Helper()
	dsn := postgresDSN(t)
	store, err := Open(t.Context(), dsn, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	base := t.TempDir()
	o := BootstrapOptions{Directory: filepath.Join(base, "online"), OfflineDirectory: filepath.Join(base, "offline"), Installation: "test", SignerHosts: []string{"localhost", "127.0.0.1"}, Gateways: []string{"gateway-a", "gateway-b"}}
	if err = Bootstrap(t.Context(), store, o); err != nil {
		t.Fatal(err)
	}
	e, err := LoadEngine(t.Context(), store, o.Directory, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return e, o, dsn
}
func newRequest(t *testing.T, id string) Request {
	t.Helper()
	key, err := pki.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	return Request{RequestID: id, Profile: VPNClient, CSR: csr, CommonName: "device-a"}
}
func mustSign(t *testing.T, e *Engine, id string) Result {
	t.Helper()
	r, err := e.Sign(t.Context(), "control", newRequest(t, id))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBootstrapRetryOfflineRootsAndConflict(t *testing.T) {
	t.Parallel()
	e, o, dsn := fixture(t)
	original, err := os.ReadFile(filepath.Join(o.Directory, "services", "control", "certificate.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(o.OfflineDirectory, o.OfflineDirectory+"-unmounted"); err != nil {
		t.Fatal(err)
	}
	if err = Bootstrap(t.Context(), e.store, o); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(filepath.Join(o.Directory, "services", "control", "certificate.pem"))
	if !bytes.Equal(original, again) {
		t.Fatal("bootstrap rotated credentials")
	}
	changed := o
	changed.Installation = "other"
	if err = Bootstrap(t.Context(), e.store, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting bootstrap: %v", err)
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			s, err := Open(t.Context(), dsn, false)
			if err != nil {
				t.Error(err)
				return
			}
			s.Close()
		})
	}
	wg.Wait()
	plaintext, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	query := plaintext.Query()
	query.Set("sslmode", "disable")
	plaintext.RawQuery = query.Encode()
	if insecure, err := Open(t.Context(), plaintext.String(), false); err == nil {
		insecure.Close()
		t.Fatal("production accepted plaintext PostgreSQL")
	}
}

func TestConcurrentIssuanceAndConflict(t *testing.T) {
	t.Parallel()
	e, _, _ := fixture(t)
	req := newRequest(t, "concurrent")
	results := make(chan Result, 12)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			r, err := e.Sign(t.Context(), "control", req)
			if err != nil {
				t.Error(err)
				return
			}
			results <- r
		})
	}
	wg.Wait()
	close(results)
	var first Result
	count := 0
	for r := range results {
		if first.Fingerprint == "" {
			first = r
		}
		if first != r {
			t.Fatal("retry changed certificate")
		}
		count++
	}
	if count != 12 {
		t.Fatal("lost concurrent results")
	}
	req.CommonName = "another-device"
	if _, err := e.Sign(t.Context(), "control", req); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed request: %v", err)
	}
	var audit int
	if err := e.store.pool.QueryRow(t.Context(), `SELECT count(*) FROM signing_audit WHERE caller='control' AND request_id='concurrent'`).Scan(&audit); err != nil || audit != 1 {
		t.Fatalf("audit %d: %v", audit, err)
	}
}

func TestCrashBoundariesResumeAndDatabaseFailure(t *testing.T) {
	t.Parallel()
	e, o, dsn := fixture(t)
	for _, point := range []string{"reserved", "signed", "before_commit", "committed"} {
		t.Run(point, func(t *testing.T) {
			req := newRequest(t, "crash-"+point)
			e.checkpoint = func(p string) error {
				if p == point {
					return errors.New("injected crash")
				}
				return nil
			}
			if result, err := e.Sign(t.Context(), "control", req); err == nil || result.CertificatePEM != "" {
				t.Fatal("uncommitted success escaped")
			}
			e.checkpoint = nil
			var before string
			_ = e.store.pool.QueryRow(t.Context(), `SELECT serial::text FROM signing_requests WHERE caller='control' AND request_id=$1`, req.RequestID).Scan(&before)
			reopened, err := Open(t.Context(), dsn, false)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			next, err := LoadEngine(t.Context(), reopened, o.Directory, Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if err = next.Recover(t.Context()); err != nil {
				t.Fatal(err)
			}
			r, err := next.Sign(t.Context(), "control", req)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := pki.Certificate([]byte(r.CertificatePEM))
			if err != nil {
				t.Fatal(err)
			}
			if cert.SerialNumber.String() != before {
				t.Fatal("recovery allocated another serial")
			}
		})
	}
	broken, err := Open(t.Context(), dsn, false)
	if err != nil {
		t.Fatal(err)
	}
	next, err := LoadEngine(t.Context(), broken, o.Directory, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	broken.Close()
	if r, err := next.Sign(t.Context(), "control", newRequest(t, "database-down")); err == nil || r.CertificatePEM != "" {
		t.Fatal("database outage returned certificate")
	}
}

func TestRenewalRotatesKeyWithoutChangingAuthority(t *testing.T) {
	t.Parallel()
	e, o, _ := fixture(t)
	cert, err := ServiceCertificate(filepath.Join(o.Directory, "services", "control"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	caller := "spiffe://test/service/control/primary"
	request := newRequest(t, "renew-control")
	result, err := e.Renew(t.Context(), caller, leaf, Renewal{RequestID: request.RequestID, CSR: request.CSR})
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := pki.Certificate([]byte(result.CertificatePEM))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(leaf.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo) || !signerclient.SameAuthority(leaf, renewed) {
		t.Fatal("renewal failed to rotate key or changed authority")
	}
	old, err := e.renewalSource(t.Context(), e.store.pool, pki.Fingerprint(leaf.Raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Request){func(r *Request) { r.Identity = "spiffe://test/service/signer/primary" }, func(r *Request) { r.DNSNames = []string{"evil.example"} }, func(r *Request) { r.LifetimeSeconds++ }} {
		attempt := old
		attempt.RequestID = "escalate"
		attempt.CSR = request.CSR
		attempt.RenewalFrom = pki.Fingerprint(leaf.Raw)
		change(&attempt)
		if _, err = e.Sign(t.Context(), caller, attempt); err == nil {
			t.Fatal("renewal escalation accepted")
		}
	}
	if _, err = e.Revoke(t.Context(), "host-local", RevokeRequest{RequestID: "revoke-service", Fingerprint: pki.Fingerprint(leaf.Raw), Reason: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Renew(t.Context(), caller, leaf, Renewal{RequestID: "after-revoke", CSR: request.CSR}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked renewal: %v", err)
	}
}

func TestRevocationCRLRecoveryAndConcurrentNumbers(t *testing.T) {
	t.Parallel()
	e, _, _ := fixture(t)
	r := mustSign(t, e, "to-revoke")
	e.checkpoint = func(point string) error {
		if point == "crl_signed" {
			return errors.New("crash")
		}
		return nil
	}
	request := RevokeRequest{RequestID: "revocation", Fingerprint: r.Fingerprint, Reason: 1}
	out, err := e.Revoke(t.Context(), "control", request, VPNClient)
	if err != nil || out.CRLPublished || out.RevokedAt.IsZero() {
		t.Fatalf("lost pending revocation: %+v %v", out, err)
	}
	e.checkpoint = nil
	der, err := e.RefreshCRL(t.Context(), "vpn", false)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil || len(crl.RevokedCertificateEntries) != 1 {
		t.Fatal("recovery missed revocation")
	}
	again, err := e.Revoke(t.Context(), "control", request, VPNClient)
	if err != nil || !again.CRLPublished || !again.RevokedAt.Equal(out.RevokedAt) {
		t.Fatalf("retry mismatch: %v", err)
	}
	request.Reason = 4
	if _, err = e.Revoke(t.Context(), "control", request, VPNClient); !errors.Is(err, ErrConflict) {
		t.Fatal("changed revocation accepted")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := e.RefreshCRL(t.Context(), "vpn", true); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	var duplicates bool
	err = e.store.pool.QueryRow(t.Context(), `SELECT count(*)!=count(DISTINCT number) FROM crls WHERE issuer_id='vpn'`).Scan(&duplicates)
	if err != nil || duplicates {
		t.Fatal("CRL number collision")
	}
	oldNow := e.now
	e.now = func() time.Time { return oldNow().Add(20 * time.Hour) }
	fresh, err := e.RefreshCRL(t.Context(), "vpn", false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(der, fresh) {
		t.Fatal("CRL not refreshed without new revocations")
	}
}

func testServer(t *testing.T, e *Engine, o BootstrapOptions) (*httptest.Server, *mtls.CRLs) {
	t.Helper()
	roots, lists, err := Trust(o.Directory)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ServiceCertificate(filepath.Join(o.Directory, "services", "signer"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := e.Handler(HandlerConfig{ControlIdentities: []string{"spiffe://test/service/control/primary"}, CRLs: lists, RootCRLs: func(id string) ([]byte, error) {
		return os.ReadFile(filepath.Join(o.Directory, strings.TrimSuffix(id, "-root"), "root.crl"))
	}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = mtls.ServerTLS(cert, roots)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, lists
}
func testClient(t *testing.T, o BootstrapOptions, base, service string) (*Client, *mtls.CRLs) {
	t.Helper()
	roots, lists, err := Trust(o.Directory)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ServiceCertificate(filepath.Join(o.Directory, "services", service))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(base, "spiffe://test/service/signer/primary", cert, roots, lists)
	if err != nil {
		t.Fatal(err)
	}
	return client, lists
}

func TestRealMTLSAuthorizationRecoveryAndRenewal(t *testing.T) {
	t.Parallel()
	e, o, _ := fixture(t)
	server, lists := testServer(t, e, o)
	control, _ := testClient(t, o, server.URL, "control")
	ra, _ := testClient(t, o, server.URL, "ra")
	request := newRequest(t, "http-issue")
	result, err := control.Issue(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ra.Issue(t.Context(), newRequest(t, "bypass")); err == nil {
		t.Fatal("RA issued directly")
	}
	if _, err = ra.Lookup(t.Context(), request.RequestID); err == nil {
		t.Fatal("cross-caller lookup")
	}
	bad := newRequest(t, "bad-profile")
	bad.Profile = ManagementService
	bad.Identity = "spiffe://test/service/signer/primary"
	bad.CommonName = ""
	if _, err = control.Issue(t.Context(), bad); err == nil {
		t.Fatal("control minted service credential")
	}
	for _, body := range []string{`{"request_id":"x","csr_der":"","extra":true}`, `{} {}`, strings.Repeat(" ", 65<<10) + `{}`} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/api/v1/renew", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		response, err := testTransport(t, o, "control", false).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 400 {
			t.Fatalf("malformed body accepted: %d", response.StatusCode)
		}
	}
	// Real TLS rejects a VPN credential before any management method executes.
	key, _ := pki.NewKey()
	csr, _ := pki.NewCSR(key)
	vpn, err := e.Sign(t.Context(), "control", Request{RequestID: "vpn-tls", Profile: VPNClient, CommonName: "device", CSR: csr})
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := pki.KeyPEM(key)
	vpnTLS, err := tls.X509KeyPair([]byte(vpn.CertificatePEM+vpn.IssuerPEM), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots, _, _ := Trust(o.Directory)
	wrong, err := NewClient(server.URL, "spiffe://test/service/signer/primary", vpnTLS, roots, lists)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = wrong.Issue(t.Context(), request); err == nil {
		t.Fatal("VPN certificate authenticated to management")
	}
	// An empty cached view fails normal methods but can retrieve signed CRLs.
	empty := &mtls.CRLs{}
	cert, _ := ServiceCertificate(filepath.Join(o.Directory, "services", "control"))
	recovering, err := NewClient(server.URL, "spiffe://test/service/signer/primary", cert, roots, empty)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = recovering.Lookup(t.Context(), request.RequestID); err == nil {
		t.Fatal("missing CRL accepted")
	}
	if err = recovering.RefreshCRLs(t.Context(), o.Directory, empty); err != nil {
		t.Fatal(err)
	}
	if got, err := recovering.Lookup(t.Context(), request.RequestID); err != nil || got.Fingerprint != result.Fingerprint {
		t.Fatalf("CRL recovery failed: %v", err)
	}
	serviceDir := filepath.Join(o.Directory, "services", "ra")
	renewed, err := RenewService(t.Context(), server.URL, "spiffe://test/service/signer/primary", o.Directory, serviceDir, "rotate-http")
	if err != nil {
		t.Fatal(err)
	}
	current, err := ServiceCertificate(serviceDir)
	if err != nil || pki.Fingerprint(current.Certificate[0]) != renewed.Fingerprint {
		t.Fatalf("generation not activated: %v", err)
	}
	if _, err = RenewService(t.Context(), server.URL, "spiffe://test/service/signer/primary", o.Directory, serviceDir, "rotate-http"); err != nil {
		t.Fatal("renewal retry failed", err)
	}
}

func TestProfileBounds(t *testing.T) {
	t.Parallel()
	e, _, _ := fixture(t)
	for n, mutate := range []func(*Request){func(r *Request) { r.LifetimeSeconds = 1 << 50 }, func(r *Request) { r.CommonName = "../x" }, func(r *Request) { r.Identity = "spiffe://test/service/control/primary" }, func(r *Request) { r.DNSNames = []string{"extra.example"} }, func(r *Request) { r.CSR = []byte("forged") }} {
		r := newRequest(t, fmt.Sprintf("invalid-%d", n))
		mutate(&r)
		if _, err := e.Sign(t.Context(), "control", r); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid profile accepted: %v", err)
		}
	}
}

func TestRuntimeConfigRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	raw, _ := json.Marshal(map[string]string{"unexpected": "yes"})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRuntimeConfig(path); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestInterruptedBootstrapPreservesKeysAndLedger(t *testing.T) {
	t.Parallel()
	e, o, _ := fixture(t)
	dir := filepath.Join(o.Directory, "services", "control")
	key, _ := os.ReadFile(filepath.Join(dir, "key.pem"))
	cert, _ := os.ReadFile(filepath.Join(dir, "certificate.pem"))
	if err := os.Remove(filepath.Join(o.Directory, "bootstrap.complete")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "certificate.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "certificate.pem"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Bootstrap(t.Context(), e.store, o); err == nil {
		t.Fatal("publication failure ignored")
	}
	if err := os.Remove(filepath.Join(dir, "certificate.pem")); err != nil {
		t.Fatal(err)
	}
	if err := Bootstrap(t.Context(), e.store, o); err != nil {
		t.Fatal(err)
	}
	againKey, _ := os.ReadFile(filepath.Join(dir, "key.pem"))
	againCert, _ := os.ReadFile(filepath.Join(dir, "certificate.pem"))
	if !bytes.Equal(key, againKey) || !bytes.Equal(cert, againCert) {
		t.Fatal("interrupted provisioning rotated key or certificate")
	}
}

func TestExpiredPendingRenewalAndOfflineRootRevocation(t *testing.T) {
	t.Parallel()
	e, o, _ := fixture(t)
	cert, _ := ServiceCertificate(filepath.Join(o.Directory, "services", "control"))
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	req := newRequest(t, "expires")
	e.checkpoint = func(point string) error {
		if point == "reserved" {
			return errors.New("interrupted")
		}
		return nil
	}
	if _, err := e.Renew(t.Context(), "spiffe://test/service/control/primary", leaf, Renewal{RequestID: req.RequestID, CSR: req.CSR}); err == nil {
		t.Fatal("failure hook missed")
	}
	e.checkpoint = nil
	e.now = func() time.Time { return leaf.NotAfter.Add(time.Minute) }
	if err := e.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := e.store.pool.QueryRow(t.Context(), `SELECT state FROM signing_requests WHERE request_id='expires'`).Scan(&state); err != nil || state != "failed" {
		t.Fatalf("expired request kept pending: %s %v", state, err)
	}
	e.now = time.Now
	rootDir := filepath.Join(o.OfflineDirectory, "vpn")
	online := filepath.Join(o.Directory, "vpn", "root.crl")
	if err := RootCRL(rootDir, online, e.issuers["vpn"].Certificate.SerialNumber.String(), 2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Sign(t.Context(), "control", newRequest(t, "revoked-issuer")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked issuer signed: %v", err)
	}
	if _, err := LoadEngine(t.Context(), e.store, o.Directory, Limits{}); err == nil {
		t.Fatal("revoked issuer started")
	}
}

func TestOfflineCASignAndImport(t *testing.T) {
	t.Parallel()
	_, o, _ := fixture(t)
	dir := t.TempDir()
	key, _ := pki.NewKey()
	keyRaw, _ := pki.KeyPEM(key)
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyPath, keyRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	csr, _ := pki.NewCSR(key)
	csrPath := filepath.Join(dir, "request.der")
	if err := os.WriteFile(csrPath, csr, 0o600); err != nil {
		t.Fatal(err)
	}
	issuerPath := filepath.Join(dir, "issuer.pem")
	rootDir := filepath.Join(o.OfflineDirectory, "vpn")
	if err := SignIntermediate(rootDir, csrPath, "replacement-issuer", issuerPath); err != nil {
		t.Fatal(err)
	}
	if err := SignIntermediate(rootDir, csrPath, "replacement-issuer", issuerPath); !errors.Is(err, ErrConflict) {
		t.Fatal("CA overwrote existing output")
	}
	out := filepath.Join(dir, "import")
	if err := ImportDomain(out, "vpn", filepath.Join(rootDir, "root.pem"), issuerPath, keyPath, filepath.Join(rootDir, "root.crl")); err != nil {
		t.Fatal(err)
	}
	if err := ImportDomain(out, "vpn", filepath.Join(rootDir, "root.pem"), issuerPath, keyPath, filepath.Join(rootDir, "root.crl")); err != nil {
		t.Fatal("import not repeatable", err)
	}
	if _, err := os.Stat(filepath.Join(out, "vpn", "root-key.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("root key online")
	}
}

func TestRecoveryClientCannotCallOrdinaryMethods(t *testing.T) {
	t.Parallel()
	e, o, _ := fixture(t)
	server, _ := testServer(t, e, o)
	client := testTransport(t, o, "control", true)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/api/v1/issuers/vpn", nil)
	if err != nil {
		t.Fatal(err)
	}
	if response, err := client.Do(request); err == nil {
		response.Body.Close()
		t.Fatal("CRL exception used for ordinary method")
	}
}

func testTransport(t *testing.T, o BootstrapOptions, service string, recovery bool) *http.Client {
	t.Helper()
	roots, lists, err := Trust(o.Directory)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ServiceCertificate(filepath.Join(o.Directory, "services", service))
	if err != nil {
		t.Fatal(err)
	}
	c, err := mtls.Client(cert, roots, "spiffe://test/service/signer/primary", lists, recovery)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
