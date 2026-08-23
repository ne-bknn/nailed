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
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ne-bknn/nailed/ra/internal/adapter/openbao"
	"github.com/ne-bknn/nailed/ra/internal/port"
)

// The integration test provisions a dev-mode OpenBao the way PLAN.md §7
// prescribes for production — root → issuing intermediate, per-tier roles with
// policy OIDs, CRL config, audit device, least-privilege AppRole — and then
// exercises the full Gateway lifecycle through the AppRole-scoped token.

const (
	mountRoot = "pki"
	mountInt  = "pki_int"
	rootToken = "test-root-token"

	// Placeholder policy OIDs; the real assignments are open (PLAN.md §11).
	tier1OID = "1.3.6.1.4.1.64266.1.1"
	tier2OID = "1.3.6.1.4.1.64266.1.2"
)

// raPolicy is the least-privilege policy the RA runs under (PLAN.md §7):
// sign on the tier roles, revoke, read chain + CRL — nothing else.
const raPolicy = `
path "pki_int/sign/tier1"    { capabilities = ["update"] }
path "pki_int/sign/tier2"    { capabilities = ["update"] }
path "pki_int/revoke"        { capabilities = ["update"] }
path "pki_int/cert/ca_chain" { capabilities = ["read"] }
path "pki_int/cert/crl"      { capabilities = ["read"] }
path "pki_int/crl"           { capabilities = ["read"] }
`

func TestMain(m *testing.M) {
	// testcontainers-go probes docker sockets only; point it at rootless
	// podman when nothing is configured. Ryuk needs a privileged container
	// under rootless podman, so disable it — containers are terminated by
	// t.Cleanup instead.
	if os.Getenv("DOCKER_HOST") == "" {
		sock := fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid())
		if _, err := os.Stat(sock); err == nil {
			os.Setenv("DOCKER_HOST", "unix://"+sock)
			if os.Getenv("TESTCONTAINERS_RYUK_DISABLED") == "" {
				os.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true")
			}
		}
	}
	os.Exit(m.Run())
}

func TestGatewayLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: needs a container runtime")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	addr := startOpenBao(t, ctx)
	root := newClient(t, addr, rootToken)
	rootCertPEM := setupPKI(t, ctx, root)
	raToken := setupAppRole(t, ctx, root)
	ra := newClient(t, addr, raToken)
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
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("chain verification: %v", err)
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
		_, err := ra.Logical().WriteWithContext(ctx, mountInt+"/roles/evil", map[string]interface{}{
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

func startOpenBao(t *testing.T, ctx context.Context) string {
	t.Helper()
	image := os.Getenv("NAILED_TEST_OPENBAO_IMAGE")
	if image == "" {
		image = "docker.io/openbao/openbao:2.6.2"
	}
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			ExposedPorts: []string{"8200/tcp"},
			Env: map[string]string{
				"BAO_DEV_ROOT_TOKEN_ID":  rootToken,
				"BAO_DEV_LISTEN_ADDRESS": "0.0.0.0:8200",
			},
			Cmd:        []string{"server", "-dev"},
			WaitingFor: wait.ForHTTP("/v1/sys/health").WithPort("8200/tcp").WithStartupTimeout(60 * time.Second),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("start openbao container: %v", err)
	}
	endpoint, err := ctr.PortEndpoint(ctx, "8200/tcp", "http")
	if err != nil {
		t.Fatalf("container endpoint: %v", err)
	}
	return endpoint
}

func newClient(t *testing.T, addr, token string) *api.Client {
	t.Helper()
	cfg := api.DefaultConfig()
	cfg.Address = addr
	c, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	c.SetToken(token)
	return c
}

// setupPKI provisions the hierarchy per PLAN.md §7 and returns the root CA
// certificate PEM.
func setupPKI(t *testing.T, ctx context.Context, c *api.Client) []byte {
	t.Helper()

	if err := c.Sys().MountWithContext(ctx, mountRoot, &api.MountInput{
		Type: "pki", Config: api.MountConfigInput{MaxLeaseTTL: "87600h"},
	}); err != nil {
		t.Fatalf("mount %s: %v", mountRoot, err)
	}
	if err := c.Sys().MountWithContext(ctx, mountInt, &api.MountInput{
		Type: "pki", Config: api.MountConfigInput{MaxLeaseTTL: "43800h"},
	}); err != nil {
		t.Fatalf("mount %s: %v", mountInt, err)
	}

	rootResp := write(t, ctx, c, mountRoot+"/root/generate/internal", map[string]interface{}{
		"common_name": "nailed Test Root CA",
		"key_type":    "ec",
		"key_bits":    256,
		"ttl":         "87600h",
	})
	rootPEM := rootResp.Data["certificate"].(string)

	csrResp := write(t, ctx, c, mountInt+"/intermediate/generate/internal", map[string]interface{}{
		"common_name": "nailed Test Issuing CA",
		"key_type":    "ec",
		"key_bits":    256,
	})
	intResp := write(t, ctx, c, mountRoot+"/root/sign-intermediate", map[string]interface{}{
		"csr": csrResp.Data["csr"].(string),
		"ttl": "43800h",
	})
	// Set the full chain so cert/ca_chain serves intermediate + root.
	write(t, ctx, c, mountInt+"/intermediate/set-signed", map[string]interface{}{
		"certificate": intResp.Data["certificate"].(string) + "\n" + rootPEM,
	})

	for role, oid := range map[string]string{"tier1": tier1OID, "tier2": tier2OID} {
		write(t, ctx, c, mountInt+"/roles/"+role, map[string]interface{}{
			"allow_any_name":      true,
			"enforce_hostnames":   false,
			"key_type":            "any",
			"ttl":                 "24h",
			"max_ttl":             "72h",
			"key_usage":           []string{"DigitalSignature"},
			"ext_key_usage":       []string{"ClientAuth"},
			"use_csr_common_name": false,
			"use_csr_sans":        false,
			"policy_identifiers":  []string{oid},
			"server_flag":         false,
			"client_flag":         true,
		})
	}

	write(t, ctx, c, mountInt+"/config/crl", map[string]interface{}{
		"expiry": "24h", "ocsp_disable": true,
	})
	write(t, ctx, c, mountInt+"/config/urls", map[string]interface{}{
		"crl_distribution_points": []string{"http://crl.nailed.test/crl.der"},
		"issuing_certificates":    []string{"http://ra.nailed.test/ca"},
	})

	// The issuance audit device (PLAN.md §7) is not provisioned here: since
	// OpenBao 2.6 audit devices are declarative server config, i.e. a
	// deployment concern, and cannot be enabled via the API.

	return []byte(rootPEM)
}

// setupAppRole enables AppRole auth, binds the least-privilege policy, and
// returns a token obtained through a real role_id/secret_id login.
func setupAppRole(t *testing.T, ctx context.Context, c *api.Client) string {
	t.Helper()

	if err := c.Sys().EnableAuthWithOptionsWithContext(ctx, "approle", &api.EnableAuthOptions{Type: "approle"}); err != nil {
		t.Fatalf("enable approle: %v", err)
	}
	if err := c.Sys().PutPolicyWithContext(ctx, "nailed-ra", raPolicy); err != nil {
		t.Fatalf("put policy: %v", err)
	}
	write(t, ctx, c, "auth/approle/role/nailed-ra", map[string]interface{}{
		"token_policies": "nailed-ra",
		"token_ttl":      "1h",
		"token_max_ttl":  "4h",
	})

	roleID, err := c.Logical().ReadWithContext(ctx, "auth/approle/role/nailed-ra/role-id")
	if err != nil {
		t.Fatalf("read role-id: %v", err)
	}
	secretID := write(t, ctx, c, "auth/approle/role/nailed-ra/secret-id", map[string]interface{}{})

	login := write(t, ctx, c, "auth/approle/login", map[string]interface{}{
		"role_id":   roleID.Data["role_id"].(string),
		"secret_id": secretID.Data["secret_id"].(string),
	})
	if login.Auth == nil || login.Auth.ClientToken == "" {
		t.Fatal("approle login returned no token")
	}
	return login.Auth.ClientToken
}

func write(t *testing.T, ctx context.Context, c *api.Client, path string, data map[string]interface{}) *api.Secret {
	t.Helper()
	secret, err := c.Logical().WriteWithContext(ctx, path, data)
	if err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return secret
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
