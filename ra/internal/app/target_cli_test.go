package app_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"gitcode.cdek.tech/security/network/openvpn/management-server/control/human"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

func exerciseHumanCredential(t *testing.T, humans *human.Service, session, managementURL string, roots *x509.CertPool, lists *mtls.CRLs) {
	t.Helper()
	key, err := pki.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	id, token, err := humans.Store.StartCLI(t.Context(), csr, []string{"self:read"})
	if err != nil {
		t.Fatal(err)
	}
	if err = humans.Store.ApproveCLI(t.Context(), session, id); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"poll_token": token})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/cli/poll", bytes.NewReader(body))
	response := httptest.NewRecorder()
	humans.Handler().ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("CLI issue: %d %s", response.Code, response.Body.String())
	}
	var result struct {
		Certificate string `json:"certificate_pem"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.KeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(result.Certificate), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	client, err := mtls.Client(pair, roots, "spiffe://test/service/control/primary", lists, false)
	if err != nil {
		t.Fatal(err)
	}
	requestStatus := func(method, path string) int {
		t.Helper()
		request, requestErr := http.NewRequestWithContext(t.Context(), method, managementURL+path, http.NoBody)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		reply, requestErr := client.Do(request)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		_ = reply.Body.Close()
		return reply.StatusCode
	}
	if status := requestStatus(http.MethodGet, "/api/auth/me"); status != http.StatusOK {
		t.Fatalf("human mTLS: %d", status)
	}
	if status := requestStatus(http.MethodPost, "/api/v1/enrollment/account"); status != http.StatusForbidden {
		t.Fatalf("human acted as RA: %d", status)
	}
	if status := requestStatus(http.MethodPost, "/api/cli/logout"); status != http.StatusOK {
		t.Fatalf("logout: %d", status)
	}
	if status := requestStatus(http.MethodGet, "/api/auth/me"); status != http.StatusForbidden {
		t.Fatalf("revoked human credential: %d", status)
	}
}
