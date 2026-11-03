package signerd

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func TestRuntimeVerifiedPostgresTLSAndShutdown(t *testing.T) {
	engine, o, dsn := fixture(t)
	// A still-valid short credential exercises automatic self-renewal on the
	// first maintenance cycle, without waiting for wall-clock expiry.
	engine.now = func() time.Time { return time.Now().Add(-59 * time.Second) }
	serviceDir := filepath.Join(o.Directory, "services", "signer")
	short, err := engine.Provision(t.Context(), filepath.Join(serviceDir, "renewals", "short-bootstrap"), Request{RequestID: "short-bootstrap", Profile: ManagementService, Identity: "spiffe://test/service/signer/primary", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, LifetimeSeconds: 90})
	if err != nil {
		t.Fatal(err)
	}
	if err = mtls.WriteFile(filepath.Join(serviceDir, "current"), []byte("short-bootstrap"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VPN_SIGNER_RUNTIME_TEST_DSN", dsn)
	listen := freeAddress(t)
	operator := freeAddress(t)
	cfg := RuntimeConfig{Directory: o.Directory, Listen: listen, OperatorListen: operator, PublicURL: "https://" + listen, DatabaseEnv: "VPN_SIGNER_RUNTIME_TEST_DSN", ControlIdentities: []string{"spiffe://test/service/control/primary"}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(15 * time.Second):
			t.Error("runtime failed to shut down")
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		client := http.Client{Timeout: time.Second}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+operator+"/readyz", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("runtime never became ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	active, err := ServiceCertificate(serviceDir)
	if err != nil {
		t.Fatal(err)
	}
	if pki.Fingerprint(active.Certificate[0]) == short.Fingerprint {
		t.Fatal("runtime did not rotate its expiring credential")
	}
	control, _ := testClient(t, o, cfg.PublicURL, "control")
	if _, err = control.Issue(t.Context(), newRequest(t, "running-service")); err != nil {
		t.Fatal(err)
	}
	// A client with the wrong expected service identity cannot use this listener.
	roots, lists, err := Trust(o.Directory)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := ServiceCertificate(filepath.Join(o.Directory, "services", "control"))
	if err != nil {
		t.Fatal(err)
	}
	bad, err := NewClient(cfg.PublicURL, "spiffe://test/service/signer/other", certificate, roots, lists)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bad.Issue(t.Context(), newRequest(t, "wrong-server")); err == nil {
		t.Fatal("wrong server identity accepted")
	}
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+operator+"/metrics", nil)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("metrics unavailable")
	}
}
