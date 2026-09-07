package openbao_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	api "github.com/openbao/openbao/api/v2"

	"github.com/ne-bknn/nailed/ra/internal/adapter/openbao"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/testutil"
)

// The integration test provisions a dev-mode OpenBao the way PLAN.md §7
// prescribes for production (via testutil.SetupPKI) plus a least-privilege
// AppRole, and exercises the full Gateway lifecycle through the AppRole token.

const (
	mountInt = "pki_int"

	// Placeholder policy OIDs; the real assignments are open (PLAN.md §11).
	tier1OID = "1.3.6.1.4.1.64266.1.1"
	tier2OID = "1.3.6.1.4.1.64266.1.2"
)

// raPolicy is the least-privilege policy the RA runs under (PLAN.md §7):
// sign on the tier roles, revoke, read certs/chain/CRL — nothing else.
const raPolicy = `
path "pki_int/sign/tier1"    { capabilities = ["update"] }
path "pki_int/sign/tier2"    { capabilities = ["update"] }
path "pki_int/revoke"        { capabilities = ["update"] }
path "pki_int/cert/*"        { capabilities = ["read"] }
path "pki_int/crl"           { capabilities = ["read"] }
`

func TestMain(m *testing.M) {
	if err := testutil.EnsureContainerEnv(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestGatewayLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: needs a container runtime")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	addr := testutil.StartOpenBao(t, ctx)
	root := testutil.NewBaoClient(t, addr, testutil.RootToken)
	rootCertPEM := testutil.SetupPKI(t, ctx, root, map[string]string{"tier1": tier1OID, "tier2": tier2OID})
	roleID, secretID := setupAppRole(t, ctx, root)

	ra := testutil.NewBaoClient(t, addr, "")
	if err := openbao.LoginAppRole(ctx, ra, roleID, secretID); err != nil {
		t.Fatalf("LoginAppRole: %v", err)
	}
	gw := openbao.New(ra, mountInt)

	csrPEM, pub := genCSR(t)
	issued, err := gw.Sign(ctx, port.SignRequest{
		Role:       "tier1",
		CSR:        csrPEM,
		CommonName: "alice@corp.test",
		TTL:        24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	leaf := parseCert(t, issued.CertPEM)

	// PolicyService-derived CN wins; the CSR's is ignored (PLAN.md §9).
	if leaf.Subject.CommonName != "alice@corp.test" {
		t.Errorf("CN = %q, want the request CN, not the CSR's", leaf.Subject.CommonName)
	}
	if !pub.Equal(leaf.PublicKey) {
		t.Error("issued cert public key != CSR key")
	}
	if !hasEKU(leaf, x509.ExtKeyUsageClientAuth) {
		t.Errorf("EKU = %v, want ClientAuth", leaf.ExtKeyUsage)
	}
	if !hasPolicyOID(leaf, tier1OID) {
		t.Errorf("policy OIDs = %v, want %s", leaf.PolicyIdentifiers, tier1OID)
	}
	if d := time.Until(leaf.NotAfter); d > 24*time.Hour || d < 23*time.Hour {
		t.Errorf("NotAfter %v not ~24h out", leaf.NotAfter)
	}
	if !leaf.NotAfter.Equal(issued.NotAfter) {
		t.Errorf("IssuedCert.NotAfter %v != cert NotAfter %v", issued.NotAfter, leaf.NotAfter)
	}

	// The leaf must verify through the returned chain to the root we created.
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootCertPEM) {
		t.Fatal("bad root cert PEM")
	}
	inters := x509.NewCertPool()
	if !inters.AppendCertsFromPEM(issued.ChainPEM) {
		t.Fatal("bad chain PEM")
	}
	if _, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("chain verification: %v", err)
	}

	fetched, err := gw.Certificate(ctx, issued.Serial)
	if err != nil {
		t.Fatalf("Certificate: %v", err)
	}
	if !parseCert(t, fetched).Equal(leaf) {
		t.Error("fetched cert != issued cert")
	}

	chain, err := gw.CAChain(ctx)
	if err != nil {
		t.Fatalf("CAChain: %v", err)
	}
	if n := strings.Count(string(chain), "BEGIN CERTIFICATE"); n < 2 {
		t.Errorf("ca_chain has %d certs, want intermediate + root", n)
	}

	revokedAt, err := gw.Revoke(ctx, issued.Serial)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if d := time.Since(revokedAt); d < 0 || d > time.Minute {
		t.Errorf("revocation time %v not ~now", revokedAt)
	}

	der, err := gw.CRL(ctx)
	if err != nil {
		t.Fatalf("CRL: %v", err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	if !crlContains(crl, serialToInt(t, issued.Serial)) {
		t.Errorf("CRL does not list revoked serial %s", issued.Serial)
	}

	t.Run("least privilege", func(t *testing.T) {
		// The AppRole token must not manage the PKI mount itself.
		_, err := ra.Logical().WriteWithContext(ctx, mountInt+"/roles/evil", map[string]any{
			"allow_any_name": true,
		})
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("role creation with RA token: err = %v, want permission denied", err)
		}
	})

	t.Run("unknown role", func(t *testing.T) {
		_, err := gw.Sign(ctx, port.SignRequest{
			Role: "no-such-role", CSR: csrPEM, CommonName: "alice@corp.test", TTL: time.Hour,
		})
		if err == nil {
			t.Error("Sign with unknown role succeeded, want error")
		}
	})
}

// setupAppRole enables AppRole auth, binds the least-privilege policy, and
// returns the role_id/secret_id pair for a real login.
func setupAppRole(t *testing.T, ctx context.Context, c *api.Client) (string, string) {
	t.Helper()

	if err := c.Sys().EnableAuthWithOptionsWithContext(ctx, "approle", &api.EnableAuthOptions{Type: "approle"}); err != nil {
		t.Fatalf("enable approle: %v", err)
	}
	if err := c.Sys().PutPolicyWithContext(ctx, "nailed-ra", raPolicy); err != nil {
		t.Fatalf("put policy: %v", err)
	}
	testutil.BaoWrite(t, ctx, c, "auth/approle/role/nailed-ra", map[string]any{
		"token_policies": "nailed-ra",
		"token_ttl":      "1h",
		"token_max_ttl":  "4h",
	})

	roleID, err := c.Logical().ReadWithContext(ctx, "auth/approle/role/nailed-ra/role-id")
	if err != nil {
		t.Fatalf("read role-id: %v", err)
	}
	secretID := testutil.BaoWrite(t, ctx, c, "auth/approle/role/nailed-ra/secret-id", map[string]any{})
	return roleID.Data["role_id"].(string), secretID.Data["secret_id"].(string)
}

// genCSR builds a P-256 CSR whose CN must NOT survive into the issued cert.
func genCSR(t *testing.T) ([]byte, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "csr-injected-cn"},
	}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), &key.PublicKey
}

func parseCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no PEM block in issued cert")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued cert: %v", err)
	}
	return cert
}

func hasEKU(cert *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == want {
			return true
		}
	}
	return false
}

func hasPolicyOID(cert *x509.Certificate, oid string) bool {
	for _, p := range cert.PolicyIdentifiers {
		if p.String() == oid {
			return true
		}
	}
	return false
}

// serialToInt converts OpenBao's colon-separated hex serial to the big.Int
// form certificates and CRL entries carry.
func serialToInt(t *testing.T, serial string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(strings.ReplaceAll(serial, ":", ""), 16)
	if !ok {
		t.Fatalf("unparseable serial %q", serial)
	}
	return n
}

func crlContains(crl *x509.RevocationList, serial *big.Int) bool {
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}
