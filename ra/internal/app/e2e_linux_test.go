package app_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/acme"

	"github.com/ne-bknn/nailed/enroll"
	"github.com/ne-bknn/nailed/linux/identity"
	"github.com/ne-bknn/nailed/linux/tpmtest"
	oidcadapter "github.com/ne-bknn/nailed/ra/internal/adapter/oidc"
	"github.com/ne-bknn/nailed/ra/internal/adapter/openbao"
	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/adapter/truststore"
	"github.com/ne-bknn/nailed/ra/internal/app"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/testutil"
	"github.com/ne-bknn/nailed/ra/migrations"
)

// The Linux client e2e proves the real client code — identity.Manager over
// the software TPM and the enroll module's portal, OIDC, ACME and ARI
// clients — against the strict RA composed with containerized Postgres and
// OpenBao. It reproduces cmd/nailed's orchestration call for call (package
// main is not importable): SSO through a headless browser → TPM device
// registration (privacy CA) → EAB → newAccount → device-attest-01 with a
// genuine TPM2_Certify → chain into the store; renewal on the persisted
// account with no SSO, ARI, revocation and the CRL; a new identity as a new
// device (PIN-protected leaf); the account fallback; and the client's view
// of the RA's rejections. One simulator stands in for /dev/tpmrm0 for the
// whole test, like one physical TPM.

// linuxCN is the CSR common name the client asks for; the RA replaces it
// with the SSO subject.
const linuxCN = "workstation.corp.test"

// linuxPIN protects the second identity of the test.
const linuxPIN = "4242"

// linuxTier is the only tier open for enrollment.
const linuxTier = "tier1"

// linuxExplanationURL is the RA's ARI explanationURL.
const linuxExplanationURL = "https://docs.example/renew"

// phaseTimeout bounds one phase of the scenario.
const phaseTimeout = time.Minute

// opener is a TPM opener as identity.OpenWith takes it: the underlying type
// of the linux module's internal tpmkey.Opener, which this module cannot
// name but can hold.
type opener = func() (transport.TPMCloser, error)

// linuxStack is the strict RA the client talks to.
type linuxStack struct {
	srv     *httptest.Server
	app     *app.App
	pool    *pgxpool.Pool
	repos   *postgres.Repos
	rootPEM []byte
	idp     *fakeIDP
	// client is what the agent uses for portal calls (cmd/nailed's
	// enrollHTTPTimeout client).
	client *http.Client
}

// linuxScenario is the running test: the stack, the shared TPM, the agent,
// and the certificates the phases hand to each other.
type linuxScenario struct {
	st    *linuxStack
	open  opener
	alice *linuxAgent

	first, renewed, second *x509.Certificate
	firstRow               domain.Certificate
}

// linuxAgent is the Linux client as cmd/nailed runs it: an identity.Manager
// over the store in home, plus what one enroll run keeps in memory (the ID
// token, obtained lazily and at most once).
type linuxAgent struct {
	st      *linuxStack
	home    string
	open    opener
	m       *identity.Manager
	subject string
	// pin is set once the identity is PIN-protected (loginIfNeeded).
	pin     []byte
	idToken string
}

func TestLinuxClientE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: needs a container runtime")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()

	// One software TPM for the whole test. The vendor provisions the EK
	// certificate first, as at manufacture; its root is what the RA trusts.
	open := tpmtest.Opener(t)
	_, _, vendorRoot := tpmtest.ProvisionEKCertificate(t, open, tpmtest.EKRSA)
	st := startLinuxStack(t, ctx, vendorRoot)
	alice := newLinuxAgent(t, st, open, "alice")

	// nailed generate-identity (no PIN).
	if err := alice.m.Generate(identity.GenerateOpts{}); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	sc := &linuxScenario{st: st, open: open, alice: alice}
	phase(t, "enroll", sc.enroll)
	phase(t, "renewal on the persisted account", sc.renewal)
	phase(t, "revoke", sc.revoke)
	phase(t, "new identity is a new device", sc.newIdentity)
	phase(t, "account fallback", sc.accountFallback)
	t.Run("rejections", sc.rejections)
}

// enroll is the first run: SSO, registration, EAB, newAccount, the order.
func (sc *linuxScenario) enroll(t *testing.T) {
	t.Helper()
	st, alice, ctx := sc.st, sc.alice, phaseCtx(t)
	sc.first = alice.enroll(t, ctx)
	sc.firstRow = st.checkIssued(t, ctx, alice, sc.first)
	if alice.idToken == "" {
		t.Error("first enrollment did not log in")
	}
	if st.idp.logins() != 1 {
		t.Errorf("%d browser logins, want 1 (registration and EAB share the token)", st.idp.logins())
	}
	acct, _, err := alice.m.Account()
	if err != nil {
		t.Fatalf("Account: %v", err)
	}
	if acct.Tier != linuxTier || !strings.HasPrefix(acct.Directory, st.srv.URL+"/") || acct.URL == "" {
		t.Errorf("persisted account %+v", acct)
	}
}

// renewal is a later CLI run: the store, not the process, carries the
// account; no SSO; ARI decides when.
func (sc *linuxScenario) renewal(t *testing.T) {
	t.Helper()
	st, alice, ctx := sc.st, sc.alice, phaseCtx(t)
	alice.reopen(t)
	if due, window := alice.renewalDue(t, ctx, time.Now()); due {
		t.Errorf("a fresh certificate is due for renewal (window %+v)", window)
	}
	sc.renewed = alice.renew(t, ctx)
	renewed := sc.renewed
	row := st.checkIssued(t, ctx, alice, renewed)
	if renewed.SerialNumber.Cmp(sc.first.SerialNumber) == 0 {
		t.Error("renewal reused the serial")
	}
	if row.AccountID == "" || row.AccountID != sc.firstRow.AccountID {
		t.Errorf("renewal account %q != enrollment account %q", row.AccountID, sc.firstRow.AccountID)
	}
	if alice.idToken != "" || st.idp.logins() != 1 {
		t.Error("renewal ran SSO")
	}
	_, window := alice.renewalDue(t, ctx, time.Now())
	if window == nil {
		t.Fatal("no ARI window for a live certificate")
	}
	if window.Start.Before(renewed.NotBefore) || !window.Start.Before(window.End) || window.End.After(renewed.NotAfter) {
		t.Errorf("ARI window [%s, %s] outside validity [%s, %s]",
			window.Start, window.End, renewed.NotBefore, renewed.NotAfter)
	}
	if window.ExplanationURL != linuxExplanationURL {
		t.Errorf("explanationURL %q, want %q", window.ExplanationURL, linuxExplanationURL)
	}
	// The ARI rule fires at the window start, the validity rule in the
	// last third: both are what the hourly timer evaluates.
	if !enroll.NeedsRenewal(window.Start, renewed.NotBefore, renewed.NotAfter, window) {
		t.Error("NeedsRenewal at the window start is false")
	}
	lastThird := renewed.NotAfter.Add(-renewed.NotAfter.Sub(renewed.NotBefore) / 3).Add(time.Minute)
	if !enroll.NeedsRenewal(lastThird, renewed.NotBefore, renewed.NotAfter, nil) {
		t.Error("NeedsRenewal in the last third without ARI is false")
	}
}

// revoke revokes the current certificate through the persisted account and
// checks the index, the CRL and ARI.
func (sc *linuxScenario) revoke(t *testing.T) {
	t.Helper()
	st, alice, ctx, renewed := sc.st, sc.alice, phaseCtx(t), sc.renewed
	acct, _, _ := alice.lifecycleState(t)
	alice.revoke(t, ctx, int(domain.ReasonKeyCompromise))
	row := st.indexRow(t, ctx, renewed)
	if row.Status != domain.CertRevoked || row.ReasonCode != domain.ReasonKeyCompromise || row.RevokedAt == nil {
		t.Fatalf("index row after revoke: %+v", row)
	}
	if _, err := alice.m.Certificate(); !errors.Is(err, identity.ErrNoCertificate) {
		t.Errorf("Certificate after revoke: %v, want ErrNoCertificate", err)
	}
	if st.indexRow(t, ctx, sc.first).Status != domain.CertActive {
		t.Error("revoking the current certificate touched the previous one")
	}
	// The CRL the relying parties fetch lists it.
	if err := st.app.RefreshCRL(ctx); err != nil {
		t.Fatalf("RefreshCRL: %v", err)
	}
	crl := st.fetchCRL(t, ctx)
	listed := slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
		return e.SerialNumber.Cmp(renewed.SerialNumber) == 0
	})
	if !listed {
		t.Errorf("CRL does not list serial %x", renewed.SerialNumber)
	}
	// ARI turns immediate; the client's decision follows.
	window, err := enroll.RenewalInfo(ctx, acct.Directory, renewed.Raw)
	if err != nil {
		t.Fatalf("RenewalInfo: %v", err)
	}
	if window.End.After(time.Now()) || !window.Start.Before(window.End) {
		t.Errorf("revoked window [%s, %s] is not immediate", window.Start, window.End)
	}
	if !enroll.NeedsRenewal(time.Now(), renewed.NotBefore, renewed.NotAfter, window) {
		t.Error("NeedsRenewal for a revoked certificate is false")
	}
}

// newIdentity is nailed generate-identity -force -pin followed by enroll:
// the leaf, chain, AK and device registration go; the account (the user's)
// stays; the new AK is a new device.
func (sc *linuxScenario) newIdentity(t *testing.T) {
	t.Helper()
	st, alice, ctx := sc.st, sc.alice, phaseCtx(t)
	if err := alice.m.Generate(identity.GenerateOpts{PIN: []byte(linuxPIN), Force: true}); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	alice.pin = []byte(linuxPIN)
	alice.reopen(t)
	if alice.m.HasAK() || alice.m.HasDevice() || !alice.m.HasAccount() {
		t.Fatalf("after a new identity: ak=%v device=%v account=%v, want false/false/true",
			alice.m.HasAK(), alice.m.HasDevice(), alice.m.HasAccount())
	}
	before, key, err := alice.m.Account()
	if err != nil {
		t.Fatalf("Account: %v", err)
	}
	if err = alice.m.EnsureAK(); err != nil {
		t.Fatalf("EnsureAK: %v", err)
	}
	// The TPM refuses to attest with the PIN-protected leaf before Login:
	// the client fails locally, before any RA verdict.
	_, err = alice.runOrder(ctx, before.Directory, key, before.URL, nil)
	if !errors.Is(err, identity.ErrLoginRequired) {
		t.Fatalf("order without Login: %v, want ErrLoginRequired", err)
	}

	sc.second = alice.enroll(t, ctx)
	row := st.checkIssued(t, ctx, alice, sc.second)
	if row.DeviceID == sc.firstRow.DeviceID {
		t.Error("the new identity kept the old device")
	}
	if keyEqual(sc.second.PublicKey, sc.first.PublicKey) {
		t.Error("the new identity kept the old key")
	}
	after, _, err := alice.m.Account()
	if err != nil {
		t.Fatalf("Account: %v", err)
	}
	if after.URL != before.URL {
		t.Errorf("account %q replaced by %q: a new device must not need a new account", before.URL, after.URL)
	}
	if st.idp.logins() != 2 {
		t.Errorf("%d browser logins, want 2 (one for the new registration)", st.idp.logins())
	}
}

// accountFallback is the account going away server-side: renew cannot
// recover (exit code 3); enroll falls back to SSO → EAB → newAccount.
func (sc *linuxScenario) accountFallback(t *testing.T) {
	t.Helper()
	st, alice, ctx := sc.st, sc.alice, phaseCtx(t)
	acct, key, _ := alice.lifecycleState(t)
	// Deactivation; to the client a revoked account looks the same
	// (unauthorized on every POST).
	cl := &acme.Client{Key: key, DirectoryURL: acct.Directory, KID: acme.KeyID(acct.URL)}
	if err := cl.DeactivateReg(ctx); err != nil {
		t.Fatalf("DeactivateReg: %v", err)
	}
	_, err := alice.runOrder(ctx, acct.Directory, key, acct.URL, nil)
	if !enroll.IsAccountRejected(err) {
		t.Fatalf("order on the deactivated account: %v, want an account rejection", err)
	}
	alice.reopen(t)
	third := alice.enroll(t, ctx)
	st.checkIssued(t, ctx, alice, third)
	after, _, err := alice.m.Account()
	if err != nil {
		t.Fatalf("Account: %v", err)
	}
	if after.URL == acct.URL || after.Directory != acct.Directory || after.Tier != linuxTier {
		t.Errorf("account after fallback %+v, want a new URL under %s", after, acct.Directory)
	}
	if st.idp.logins() != 3 {
		t.Errorf("%d browser logins, want 3", st.idp.logins())
	}
	if !keyEqual(third.PublicKey, sc.second.PublicKey) {
		t.Error("the fallback account issued to a different key")
	}
}

// rejections is the client's view of the RA refusing: a CSR for a key that
// was not attested, an AK the RA never registered, a wrong activation
// secret.
func (sc *linuxScenario) rejections(t *testing.T) {
	t.Helper()
	st, alice, ctx := sc.st, sc.alice, phaseCtx(t)
	acct, key, _ := alice.lifecycleState(t)
	t.Run("csr from a software key", func(t *testing.T) {
		soft, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		hm, err := alice.m.HardwareModule()
		if err != nil {
			t.Fatal(err)
		}
		_, err = enroll.Enroll(ctx, enroll.Input{
			Directory: acct.Directory, AccountKey: key, AccountURL: acct.URL,
			HardwareModule: hm, Attester: alice.m,
			NewCSR: func() ([]byte, error) {
				return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, soft)
			},
		})
		expectACMEError(t, err, acmeErr+"badCSR")
	})

	// mallory shares the TPM but has a fresh store: an AK the RA has never
	// seen, presented on alice's account.
	mallory := newLinuxAgent(t, st, sc.open, "alice")
	if err := mallory.m.Generate(identity.GenerateOpts{}); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := mallory.m.EnsureAK(); err != nil {
		t.Fatalf("EnsureAK: %v", err)
	}
	t.Run("unregistered ak", func(t *testing.T) {
		_, err := mallory.runOrder(ctx, acct.Directory, key, acct.URL, nil)
		expectACMEError(t, err, problemBadAttestation)
	})
	t.Run("wrong activation secret", func(t *testing.T) {
		tok := mallory.token(t, ctx)
		ekCert, _, kind, err := mallory.m.EKCertificate()
		if err != nil {
			t.Fatalf("EKCertificate: %v", err)
		}
		akPub, err := mallory.m.AKPublicArea()
		if err != nil {
			t.Fatal(err)
		}
		reg, err := enroll.RegisterTPM(ctx, st.client, st.srv.URL, tok, enroll.RegisterRequest{
			Platform: "linux", EKCert: ekCert, AKPub: akPub,
		})
		if err != nil {
			t.Fatalf("RegisterTPM: %v", err)
		}
		secret, err := mallory.m.ActivateCredential(kind, reg.CredentialBlob, reg.EncryptedSecret)
		if err != nil {
			t.Fatalf("ActivateCredential: %v", err)
		}
		_, err = enroll.ActivateTPM(ctx, st.client, st.srv.URL, tok, reg.RegistrationID, flipByte(secret))
		var pe *enroll.PortalError
		if !errors.As(err, &pe) || pe.Status != http.StatusForbidden || pe.Code != "activation_failed" {
			t.Fatalf("wrong secret: %v, want PortalError 403 activation_failed", err)
		}
		// The one attempt is spent: the right secret comes too late.
		_, err = enroll.ActivateTPM(ctx, st.client, st.srv.URL, tok, reg.RegistrationID, secret)
		if !errors.As(err, &pe) || pe.Status != http.StatusGone {
			t.Errorf("right secret after a wrong one: %v, want PortalError 410", err)
		}
		hm, err := mallory.m.HardwareModule()
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err = st.pool.QueryRow(ctx, `SELECT count(*) FROM devices WHERE serial = $1`, hm.Serial).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("%d device rows for the never-activated AK", n)
		}
	})
}

// phase runs one dependent phase; the later phases build on its state, so
// a failure stops the test here.
func phase(t *testing.T, name string, f func(t *testing.T)) {
	t.Helper()
	if !t.Run(name, f) {
		t.Fatalf("phase %q failed; the later phases depend on it", name)
	}
}

// phaseCtx bounds one phase; it ends with the subtest.
func phaseCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), phaseTimeout)
	t.Cleanup(cancel)
	return ctx
}

// startLinuxStack brings up Postgres (migrated), OpenBao (PKI provisioned),
// the fake IdP and the strict app whose TPM trust store holds tpmRootDER,
// as RA_ATTEST_TPM_ROOTS would deliver it.
func startLinuxStack(t *testing.T, ctx context.Context, tpmRootDER []byte) *linuxStack {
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
	rootPEM := testutil.SetupPKI(t, ctx, bao, map[string]string{"tier1": tier1OID, "tier2": tier2OID})
	gw := openbao.New(bao, "pki_int")

	idp := startFakeIDP(t)
	verifier, err := oidcadapter.New(ctx, idp.issuer(), clientID)
	if err != nil {
		t.Fatalf("oidc verifier: %v", err)
	}

	tpmRoots := filepath.Join(t.TempDir(), "tpm-roots.pem")
	rootPEMBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tpmRootDER})
	if err = os.WriteFile(tpmRoots, rootPEMBlock, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := truststore.Load(truststore.Config{TPMRoots: tpmRoots})
	if err != nil {
		t.Fatalf("truststore: %v", err)
	}

	st := &linuxStack{
		pool: pool, repos: postgres.NewRepos(pool), rootPEM: rootPEM, idp: idp,
		client: &http.Client{Timeout: 30 * time.Second},
	}
	st.srv = newServer(t, func(base string) http.Handler {
		// A nil Validator selects the strict service.Attestation.
		st.app = app.New(app.Config{
			ExternalURL: base, OIDCIssuer: idp.issuer(), OIDCClientID: clientID,
			ARIExplanationURL: linuxExplanationURL,
		}, app.Deps{Pool: pool, CA: gw, Verifier: verifier, TrustStore: store})
		return st.app.Handler()
	})
	return st
}

// indexRow reads the certificate index row of leaf.
func (st *linuxStack) indexRow(t *testing.T, ctx context.Context, leaf *x509.Certificate) domain.Certificate {
	t.Helper()
	row, err := st.repos.Certificates.Get(ctx, indexSerial(leaf))
	if err != nil {
		t.Fatalf("index row for %s: %v", indexSerial(leaf), err)
	}
	return row
}

// fetchCRL downloads and parses the RA's CRL.
func (st *linuxStack) fetchCRL(t *testing.T, ctx context.Context) *x509.RevocationList {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, st.srv.URL+"/crl", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /crl: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	der, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pkix-crl" {
		t.Fatalf("GET /crl: status %d, content-type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	return crl
}

// checkIssued asserts what the client and the RA must agree on after an
// order: the certificate is for the TPM key and now in the store, the
// subject is the SSO identity (not the CSR's CN), the chain verifies to the
// CA root, and the index row links the device registered for the agent's
// AK, owned by the agent's subject. Returns the index row.
func (st *linuxStack) checkIssued(
	t *testing.T, ctx context.Context, ag *linuxAgent, leaf *x509.Certificate,
) domain.Certificate {
	t.Helper()
	pub, err := ag.m.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if !pub.Equal(leaf.PublicKey) {
		t.Error("issued certificate is not for the TPM key")
	}
	if leaf.Subject.CommonName != ag.subject {
		t.Errorf("CN = %q, want %q (the SSO subject; the CSR asked for %q)", leaf.Subject.CommonName, ag.subject, linuxCN)
	}
	chain, err := ag.m.Chain()
	if err != nil {
		t.Fatalf("Chain: %v", err)
	}
	stored, err := ag.m.Certificate()
	if err != nil {
		t.Fatalf("Certificate: %v", err)
	}
	if !bytes.Equal(stored, leaf.Raw) || !bytes.Equal(chain[0], leaf.Raw) {
		t.Error("the store does not hold the issued leaf")
	}
	checkProfile(t, st.rootPEM, leaf, chain)

	dev, err := ag.m.Device()
	if err != nil {
		t.Fatalf("Device: %v", err)
	}
	hm, err := ag.m.HardwareModule()
	if err != nil {
		t.Fatal(err)
	}
	var deviceID, owner string
	if err = st.pool.QueryRow(ctx, `SELECT id, owner_subject FROM devices WHERE serial = $1`, hm.Serial).
		Scan(&deviceID, &owner); err != nil {
		t.Fatalf("devices row for AK serial %s: %v", hm.Serial, err)
	}
	row := st.indexRow(t, ctx, leaf)
	if row.DeviceID == "" || row.DeviceID != deviceID || deviceID != dev.DeviceID || owner != ag.subject {
		t.Errorf("certificates.device_id = %q; devices row %q (owner %q); store %q (want all %q, owner %q)",
			row.DeviceID, deviceID, owner, dev.DeviceID, deviceID, ag.subject)
	}
	if dev.HardwareModule != hm.String() || dev.RAURL != st.srv.URL {
		t.Errorf("device record %+v, want %s at %s", dev, hm, st.srv.URL)
	}
	if row.Subject != ag.subject || row.Status != domain.CertActive || row.Tier != domain.Tier(linuxTier) {
		t.Errorf("index row %+v", row)
	}
	return row
}

// newLinuxAgent opens a Manager over a fresh store on the shared TPM.
func newLinuxAgent(t *testing.T, st *linuxStack, open opener, subject string) *linuxAgent {
	t.Helper()
	ag := &linuxAgent{st: st, home: t.TempDir(), open: open, subject: subject}
	ag.reopen(t)
	return ag
}

// reopen re-creates the Manager from the on-disk store, as a new CLI
// invocation would: the ID token and the Manager's cached PIN go with the
// old process (the agent still knows the PIN, as $NAILED_PIN would).
func (ag *linuxAgent) reopen(t *testing.T) {
	t.Helper()
	m, err := identity.OpenWith(ag.home, ag.open)
	if err != nil {
		t.Fatalf("OpenWith: %v", err)
	}
	ag.m, ag.idToken = m, ""
}

// token is enrollSession.token: portal config → browser login, at most once
// per run.
func (ag *linuxAgent) token(t *testing.T, ctx context.Context) string {
	t.Helper()
	if ag.idToken != "" {
		return ag.idToken
	}
	cfg, err := enroll.FetchPortalConfig(ctx, ag.st.client, ag.st.srv.URL)
	if err != nil {
		t.Fatalf("FetchPortalConfig: %v", err)
	}
	if cfg.Issuer != ag.st.idp.issuer() || cfg.ClientID != clientID {
		t.Fatalf("portal config %+v, want issuer %s client %s", cfg, ag.st.idp.issuer(), clientID)
	}
	ag.st.idp.loginAs(ag.subject)
	tok, err := headlessLogin(ctx, cfg)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	ag.idToken = tok
	return tok
}

// headlessLogin runs enroll.Login with a stand-in browser: OpenURL fetches
// the authorization URL itself and follows the IdP's redirect to the
// loopback callback, like a user finishing SSO. A browser failure cancels
// the login instead of leaving it waiting for a callback that never comes.
func headlessLogin(ctx context.Context, cfg enroll.PortalConfig) (string, error) {
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var browserErr error
	tok, err := enroll.Login(lctx, enroll.LoginConfig{
		Issuer: cfg.Issuer, ClientID: cfg.ClientID, Out: io.Discard,
		OpenURL: func(authURL string) error {
			browserErr = fetchCallback(lctx, authURL)
			if browserErr != nil {
				cancel()
			}
			return browserErr
		},
	})
	if browserErr != nil {
		return "", fmt.Errorf("browser: %w", browserErr)
	}
	return tok, err
}

// fetchCallback GETs the authorization URL and follows the redirect chain
// to the client's loopback callback, which must answer 200.
func fetchCallback(ctx context.Context, authURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, resp.Request.URL, bytes.TrimSpace(body))
	}
	return nil
}

// preflight is enrollPreflight: an identity must exist; a PIN-protected one
// is logged in (loginIfNeeded).
func (ag *linuxAgent) preflight(t *testing.T) {
	t.Helper()
	status, err := ag.m.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !status.HasIdentity {
		t.Fatal("no identity")
	}
	if status.KeyType == identity.PIN {
		if err = ag.m.Login(ag.pin); err != nil {
			t.Fatalf("Login: %v", err)
		}
	}
}

// ensureRegistered is enrollSession.ensureRegistered: register the AK with
// the RA unless the store already holds a registration for this RA (EK
// certificate + AK public area → credential-activation challenge →
// TPM2_ActivateCredential → activate), and persist it.
func (ag *linuxAgent) ensureRegistered(t *testing.T, ctx context.Context) {
	t.Helper()
	if d, err := ag.m.Device(); err == nil && d.RAURL == ag.st.srv.URL {
		return
	}
	tok := ag.token(t, ctx)
	ekCert, _, kind, err := ag.m.EKCertificate()
	if err != nil {
		t.Fatalf("EKCertificate: %v", err)
	}
	akPub, err := ag.m.AKPublicArea()
	if err != nil {
		t.Fatalf("AKPublicArea: %v", err)
	}
	reg, err := enroll.RegisterTPM(ctx, ag.st.client, ag.st.srv.URL, tok, enroll.RegisterRequest{
		Platform: "linux", EKCert: ekCert, AKPub: akPub,
	})
	if err != nil {
		t.Fatalf("RegisterTPM: %v", err)
	}
	if !reg.Expires.After(time.Now()) {
		t.Errorf("registration expires %s, in the past", reg.Expires)
	}
	secret, err := ag.m.ActivateCredential(kind, reg.CredentialBlob, reg.EncryptedSecret)
	if err != nil {
		t.Fatalf("ActivateCredential: %v", err)
	}
	act, err := enroll.ActivateTPM(ctx, ag.st.client, ag.st.srv.URL, tok, reg.RegistrationID, secret)
	if err != nil {
		t.Fatalf("ActivateTPM: %v", err)
	}
	hm, err := ag.m.HardwareModule()
	if err != nil {
		t.Fatal(err)
	}
	if act.HardwareModule != hm.String() {
		t.Fatalf("RA registered hardware-module %q, the AK derives %q", act.HardwareModule, hm)
	}
	if err = ag.m.SaveDevice(identity.Device{
		HardwareModule: act.HardwareModule,
		DeviceID:       act.DeviceID,
		RAURL:          ag.st.srv.URL,
		RegisteredAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveDevice: %v", err)
	}
}

// obtainCertificate is enrollSession.obtainCertificate: the order on the
// persisted account when one matches this RA and tier, else — or when the
// RA rejects it — SSO → EAB → newAccount, persisting the new account.
func (ag *linuxAgent) obtainCertificate(t *testing.T, ctx context.Context) *enroll.Result {
	t.Helper()
	acct, key, err := ag.m.Account()
	if err == nil && acct.URL != "" && acct.Tier == linuxTier && strings.HasPrefix(acct.Directory, ag.st.srv.URL+"/") {
		res, orderErr := ag.runOrder(ctx, acct.Directory, key, acct.URL, nil)
		if orderErr == nil {
			return res
		}
		if !enroll.IsAccountRejected(orderErr) {
			t.Fatalf("order on the stored account: %v", orderErr)
		}
		t.Logf("stored account rejected (%v); creating a new one", orderErr)
	}
	tok := ag.token(t, ctx)
	eab, err := enroll.MintEAB(ctx, ag.st.client, ag.st.srv.URL, tok, linuxTier)
	if err != nil {
		t.Fatalf("MintEAB: %v", err)
	}
	// The account key is a software key: it authenticates the protocol,
	// not the device.
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ag.runOrder(ctx, eab.Directory, key, "", &eab)
	if err != nil {
		t.Fatalf("Enroll on a new account: %v", err)
	}
	if err = ag.m.SaveAccount(identity.Account{
		URL: res.AccountURL, Directory: eab.Directory, Tier: linuxTier, CreatedAt: time.Now().UTC(),
	}, key); err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	return res
}

// runOrder is cmd/nailed's runOrder: one ACME order with the TPM as
// attester and CSR signer.
func (ag *linuxAgent) runOrder(
	ctx context.Context, directory string, key crypto.Signer, accountURL string, eab *enroll.EAB,
) (*enroll.Result, error) {
	hm, err := ag.m.HardwareModule()
	if err != nil {
		return nil, err
	}
	return enroll.Enroll(ctx, enroll.Input{
		Directory:      directory,
		EAB:            eab,
		AccountKey:     key,
		AccountURL:     accountURL,
		HardwareModule: hm,
		Attester:       ag.m,
		NewCSR:         func() ([]byte, error) { return ag.m.CSR(linuxCN) },
	})
}

// install is installAndReport: the chain into the store, where the PKCS#11
// module reads it. Returns the parsed leaf.
func (ag *linuxAgent) install(t *testing.T, res *enroll.Result) *x509.Certificate {
	t.Helper()
	if err := ag.m.ImportChain(res.DER); err != nil {
		t.Fatalf("ImportChain: %v", err)
	}
	leaf, err := x509.ParseCertificate(res.DER[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return leaf
}

// enroll is cmdEnroll: preflight, EnsureAK, registration, the order, the
// chain into the store.
func (ag *linuxAgent) enroll(t *testing.T, ctx context.Context) *x509.Certificate {
	t.Helper()
	ag.preflight(t)
	if err := ag.m.EnsureAK(); err != nil {
		t.Fatalf("EnsureAK: %v", err)
	}
	ag.ensureRegistered(t, ctx)
	return ag.install(t, ag.obtainCertificate(t, ctx))
}

// lifecycleState is cmd/nailed's lifecycleState: what renew and revoke need
// from the store — the account with its key, the device registration and
// AK, and the current certificate.
func (ag *linuxAgent) lifecycleState(t *testing.T) (identity.Account, crypto.Signer, []byte) {
	t.Helper()
	acct, key, err := ag.m.Account()
	if err != nil {
		t.Fatalf("Account: %v", err)
	}
	if !ag.m.HasDevice() || !ag.m.HasAK() {
		t.Fatalf("device=%v ak=%v: renew and revoke need both", ag.m.HasDevice(), ag.m.HasAK())
	}
	certDER, err := ag.m.Certificate()
	if err != nil {
		t.Fatalf("Certificate: %v", err)
	}
	return acct, key, certDER
}

// renewalDue is cmdRenew's -if-needed decision: the RA's ARI window when it
// serves one, else the validity rule.
func (ag *linuxAgent) renewalDue(t *testing.T, ctx context.Context, now time.Time) (bool, *enroll.RenewalWindow) {
	t.Helper()
	acct, _, certDER := ag.lifecycleState(t)
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("stored certificate: %v", err)
	}
	window, err := enroll.RenewalInfo(ctx, acct.Directory, certDER)
	if errors.Is(err, enroll.ErrNoARI) {
		window = nil
	} else if err != nil {
		t.Fatalf("RenewalInfo: %v", err)
	}
	return enroll.NeedsRenewal(now, cert.NotBefore, cert.NotAfter, window), window
}

// renew is cmdRenew: the order on the persisted account with a fresh
// attestation and no SSO; the new chain replaces the stored one.
func (ag *linuxAgent) renew(t *testing.T, ctx context.Context) *x509.Certificate {
	t.Helper()
	acct, key, _ := ag.lifecycleState(t)
	ag.preflight(t)
	res, err := ag.runOrder(ctx, acct.Directory, key, acct.URL, nil)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if res.AccountURL != acct.URL {
		t.Errorf("renewal account %q != stored %q", res.AccountURL, acct.URL)
	}
	return ag.install(t, res)
}

// revoke is cmdRevoke: revokeCert through the persisted account, then the
// certificate leaves the store.
func (ag *linuxAgent) revoke(t *testing.T, ctx context.Context, reason int) {
	t.Helper()
	acct, key, certDER := ag.lifecycleState(t)
	if err := enroll.Revoke(ctx, acct.Directory, key, acct.URL, certDER, reason); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := ag.m.DeleteCertificate(); err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
}
