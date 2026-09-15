package testutil

import (
	"context"
	"os"
	"testing"
	"time"

	api "github.com/openbao/openbao/api/v2"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// RootToken is the dev-mode root token of test OpenBao containers.
const RootToken = "test-root-token"

// StartOpenBao runs a dev-mode OpenBao container and returns its address.
func StartOpenBao(t *testing.T, ctx context.Context) string {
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
				"BAO_DEV_ROOT_TOKEN_ID":  RootToken,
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
		t.Fatalf("openbao endpoint: %v", err)
	}
	return endpoint
}

// NewBaoClient builds an OpenBao API client with the given token.
func NewBaoClient(t *testing.T, addr, token string) *api.Client {
	t.Helper()
	cfg := api.DefaultConfig()
	cfg.Address = addr
	c, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("openbao client: %v", err)
	}
	c.SetToken(token)
	return c
}

// OpenBao request parameters shared by several PKI setup calls.
const (
	paramKeyType = "key_type"
	paramTTL     = "ttl"
)

// SetupPKI provisions the PLAN.md §7 hierarchy on mounts pki (root) and
// pki_int (issuing): root → intermediate, one role per tier with its policy
// OID, CRL config. Returns the root CA certificate PEM.
//
// The issuance audit device is not provisioned: since OpenBao 2.6 audit
// devices are declarative server config — a deployment concern — and cannot
// be enabled via the API.
func SetupPKI(t *testing.T, ctx context.Context, c *api.Client, tierOIDs map[string]string) []byte {
	t.Helper()

	if err := c.Sys().MountWithContext(ctx, "pki", &api.MountInput{
		Type: "pki", Config: api.MountConfigInput{MaxLeaseTTL: "87600h"},
	}); err != nil {
		t.Fatalf("mount pki: %v", err)
	}
	if err := c.Sys().MountWithContext(ctx, "pki_int", &api.MountInput{
		Type: "pki", Config: api.MountConfigInput{MaxLeaseTTL: "43800h"},
	}); err != nil {
		t.Fatalf("mount pki_int: %v", err)
	}

	rootResp := BaoWrite(t, ctx, c, "pki/root/generate/internal", map[string]any{
		"common_name": "nailed Test Root CA",
		paramKeyType:  "ec",
		"key_bits":    256,
		paramTTL:      "87600h",
	})
	rootPEM := dataString(t, rootResp, "certificate")

	csrResp := BaoWrite(t, ctx, c, "pki_int/intermediate/generate/internal", map[string]any{
		"common_name": "nailed Test Issuing CA",
		paramKeyType:  "ec",
		"key_bits":    256,
	})
	intResp := BaoWrite(t, ctx, c, "pki/root/sign-intermediate", map[string]any{
		"csr":    dataString(t, csrResp, "csr"),
		paramTTL: "43800h",
	})
	// Set the full chain so cert/ca_chain serves intermediate + root.
	BaoWrite(t, ctx, c, "pki_int/intermediate/set-signed", map[string]any{
		"certificate": dataString(t, intResp, "certificate") + "\n" + rootPEM,
	})

	for role, oid := range tierOIDs {
		BaoWrite(t, ctx, c, "pki_int/roles/"+role, map[string]any{
			"allow_any_name":      true,
			"enforce_hostnames":   false,
			paramKeyType:          "any",
			paramTTL:              "720h",
			"max_ttl":             "2160h", // 90 days: tier 2 validity
			"key_usage":           []string{"DigitalSignature"},
			"ext_key_usage":       []string{"ClientAuth"},
			"use_csr_common_name": false,
			"use_csr_sans":        false,
			"policy_identifiers":  []string{oid},
			"server_flag":         false,
			"client_flag":         true,
		})
	}

	BaoWrite(t, ctx, c, "pki_int/config/crl", map[string]any{
		"expiry": "24h", "ocsp_disable": true,
	})
	BaoWrite(t, ctx, c, "pki_int/config/urls", map[string]any{
		"crl_distribution_points": []string{"http://crl.nailed.test/crl.der"},
		"issuing_certificates":    []string{"http://ra.nailed.test/ca"},
	})

	return []byte(rootPEM)
}

// BaoWrite is a fatal-on-error logical write.
func BaoWrite(t *testing.T, ctx context.Context, c *api.Client, path string, data map[string]any) *api.Secret {
	t.Helper()
	secret, err := c.Logical().WriteWithContext(ctx, path, data)
	if err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return secret
}

// dataString is a fatal-on-missing string field of a response.
func dataString(t *testing.T, secret *api.Secret, key string) string {
	t.Helper()
	if secret == nil || secret.Data == nil {
		t.Fatalf("response has no data, want field %q", key)
	}
	v, ok := secret.Data[key].(string)
	if !ok {
		t.Fatalf("response field %q is %T, want string", key, secret.Data[key])
	}
	return v
}
