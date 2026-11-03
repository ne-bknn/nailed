package signerd

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// postgresDSN owns an isolated PostgreSQL server for this test, including TLS
// provisioning, readiness and termination. No external DSN or host service is used.
func postgresDSN(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("PostgreSQL integration test requires Testcontainers")
	}
	image := os.Getenv("NAILED_TEST_POSTGRES_IMAGE")
	if image == "" {
		image = "postgres:18-alpine"
	}
	container, err := testcontainers.GenericContainer(t.Context(), testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_USER": "signer", "POSTGRES_PASSWORD": "signer-test", "POSTGRES_DB": "signer"},
			// PostgreSQL requires an owner-only key. The entrypoint fixes ownership
			// before the image's normal entrypoint drops privileges to postgres.
			Entrypoint: []string{"/bin/sh", "-ec", `chown postgres:postgres /tmp/test-postgres.key; exec /usr/local/bin/docker-entrypoint.sh "$@"`, "--"},
			Cmd:        []string{"postgres", "-c", "ssl=on", "-c", "ssl_cert_file=/tmp/test-postgres.crt", "-c", "ssl_key_file=/tmp/test-postgres.key"},
			WaitingFor: wait.ForAll(
				wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
				wait.ForListeningPort("5432/tcp"),
			).WithStartupTimeoutDefault(60 * time.Second),
		},
		// Resolve the Docker host and copy its TLS credentials before first boot.
		Started: false,
	})
	testcontainers.CleanupContainer(t, container)
	if err != nil {
		t.Fatalf("create PostgreSQL test container: %v", err)
	}
	host, err := container.Host(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ca, certificate, key := postgresTLS(t, host)
	for _, file := range []struct {
		path string
		data []byte
		mode int64
	}{
		{"/tmp/test-postgres.crt", certificate, 0o644},
		{"/tmp/test-postgres.key", key, 0o600},
	} {
		if err = container.CopyToContainer(t.Context(), file.data, file.path, file.mode); err != nil {
			t.Fatal(err)
		}
	}
	if err = container.Start(t.Context()); err != nil {
		t.Fatalf("start PostgreSQL test container: %v", err)
	}
	port, err := container.MappedPort(t.Context(), "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "postgres-ca.pem")
	if err = os.WriteFile(caPath, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword("signer", "signer-test"), Host: net.JoinHostPort(host, port.Port()), Path: "/signer"}
	q := u.Query()
	q.Set("sslmode", "verify-full")
	q.Set("sslrootcert", caPath)
	u.RawQuery = q.Encode()
	return u.String()
}

// postgresTLS creates a CA and a server credential for the actual Docker host,
// which may be a remote Docker-in-Docker hostname in CI rather than loopback.
func postgresTLS(t *testing.T, host string) ([]byte, []byte, []byte) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	caKey, err := pki.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "signer PostgreSQL test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	serial, err = pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.KeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(pki.PEMCertificate(caDER)), []byte(pki.PEMCertificate(der)), keyPEM
}
