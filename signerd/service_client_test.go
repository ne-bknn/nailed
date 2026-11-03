package signerd

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/signerclient"
)

func TestGatewayServiceMaintenanceRenewalAndOfflineRestart(t *testing.T) {
	e, o, _ := fixture(t)
	e.now = func() time.Time { return time.Now().Add(-45 * time.Second) }
	dir := filepath.Join(o.Directory, "services", "short-reader")
	short, err := e.Provision(t.Context(), dir, Request{RequestID: "short-reader", Profile: ManagementService, Identity: "spiffe://test/service/openvpn/gateway-a", LifetimeSeconds: 90})
	if err != nil {
		t.Fatal(err)
	}
	e.now = time.Now
	server, _ := testServer(t, e, o)
	runtime, err := signerclient.OpenService(o.Directory, dir, server.URL, "spiffe://test/service/signer/primary")
	if err != nil {
		t.Fatal(err)
	}
	runtime.VPNCRLPath = filepath.Join(t.TempDir(), "vpn.crl")
	if err = runtime.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	active := runtime.Certificate()
	if pki.Fingerprint(active.Certificate[0]) == short.Fingerprint {
		t.Fatal("service credential was not renewed and reloaded")
	}
	if runtime.CertificateNotAfter() <= float64(time.Now().Unix()) || runtime.CRLNotAfter() <= float64(time.Now().Unix()) {
		t.Fatal("credential metrics missing")
	}
	bundle, err := os.ReadFile(runtime.VPNCRLPath)
	if err != nil {
		t.Fatal(err)
	}
	issuer, rest := pem.Decode(bundle)
	root, rest := pem.Decode(rest)
	if issuer == nil || root == nil || len(rest) != 0 {
		t.Fatal("OpenVPN needs issuer and root CRLs")
	}
	server.Close()
	reopened, err := signerclient.OpenService(o.Directory, dir, server.URL, "spiffe://test/service/signer/primary")
	if err != nil {
		t.Fatal("offline startup failed", err)
	}
	if !bytes.Equal(reopened.Certificate().Certificate[0], active.Certificate[0]) {
		t.Fatal("offline restart lost renewal")
	}
	reopened.VPNCRLPath = runtime.VPNCRLPath
	if err = reopened.Maintain(t.Context()); err == nil {
		t.Fatal("outage reported healthy")
	}
	after, err := os.ReadFile(runtime.VPNCRLPath)
	if err != nil || !bytes.Equal(after, bundle) {
		t.Fatal("failed refresh changed installed VPN CRLs", err)
	}
}
