package config_test

import "testing"

func TestManagementConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, url, token, issuer string
		valid                    bool
	}{
		{name: "disabled", valid: true},
		{name: "HTTPS", url: "https://management.example", token: "secret", issuer: "https://id.example", valid: true},
		{name: "loopback", url: "http://127.0.0.1:8000", token: "secret", issuer: "https://id.example", valid: true},
		{name: "missing token", url: "https://management.example", issuer: "https://id.example"},
		{name: "missing issuer", url: "https://management.example", token: "secret"},
		{name: "missing host", url: "https://", token: "secret", issuer: "https://id.example"},
		{name: "plaintext remote", url: "http://management.example", token: "secret", issuer: "https://id.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := load(t, map[string]string{"NAILED_RA_MANAGEMENT_URL": tc.url, "NAILED_RA_MANAGEMENT_TOKEN": tc.token, "NAILED_RA_OIDC_ISSUER": tc.issuer})
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}
