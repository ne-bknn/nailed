package signerd

import (
	"crypto/tls"
	"crypto/x509"
	"testing"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

func TestHumanProfileCannotBecomeService(t *testing.T) {
	e, o, _ := fixture(t)
	server, lists := testServer(t, e, o)
	control, _ := testClient(t, o, server.URL, "control")
	ra, _ := testClient(t, o, server.URL, "ra")
	key, _ := pki.NewKey()
	csr, _ := pki.NewCSR(key)
	uri, _ := (mtls.HumanIdentity{Installation: "test", Person: "11111111-1111-1111-1111-111111111111", Credential: "22222222-2222-2222-2222-222222222222"}).URI()
	request := Request{RequestID: "human-credential", Profile: ManagementHuman, Identity: uri, CSR: csr}
	if _, err := ra.Issue(t.Context(), request); err == nil {
		t.Fatal("RA issued human credential")
	}
	result, err := control.Issue(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := pki.Certificate([]byte(result.CertificatePEM))
	if err != nil {
		t.Fatal(err)
	}
	if cert.IsCA || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.URIs) != 1 || cert.URIs[0].String() != uri {
		t.Fatal("unexpected human certificate authority")
	}
	if _, err = mtls.CertificateIdentity(cert); err == nil {
		t.Fatal("human parsed as service")
	}
	keyPEM, _ := pki.KeyPEM(key)
	pair, err := tls.X509KeyPair([]byte(result.CertificatePEM+result.IssuerPEM), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots, _, _ := Trust(o.Directory)
	human, err := NewClient(server.URL, "spiffe://test/service/signer/primary", pair, roots, lists)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = human.Issue(t.Context(), newRequest(t, "human-bypass")); err == nil {
		t.Fatal("human issued VPN certificate directly")
	}
	if _, err = human.Renew(t.Context(), Renewal{RequestID: "human-renew", CSR: csr}); err == nil {
		t.Fatal("human used service renewal")
	}
	for _, mutate := range []func(*Request){func(r *Request) { r.Identity = "spiffe://test/service/control/primary" }, func(r *Request) { r.DNSNames = []string{"admin.example"} }, func(r *Request) { r.LifetimeSeconds = 86400 }} {
		bad := request
		bad.RequestID = "bad-human"
		mutate(&bad)
		if _, err = control.Issue(t.Context(), bad); err == nil {
			t.Fatal("human profile escaped bounds")
		}
	}
}
