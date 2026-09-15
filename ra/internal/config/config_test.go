package config_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"gitcode.cdek.tech/security/network/openvpn/svcconf"
	"github.com/ne-bknn/nailed/ra/internal/config"
)

// Precedence, the environment layer's mechanics and error rendering are
// svcconf's to test. What stays here is what is specific to the RA: the
// defaults it ships, its own validation rules, the deprecated spellings it
// still accepts, and table/struct parity.
//
// These used to drive the process environment with t.Setenv and so could not
// run in parallel; the injected lookup makes them hermetic.

func envFrom(env map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		value, ok := env[key]

		return value, ok
	}
}

func load(t *testing.T, env map[string]string) (config.Config, []string, error) {
	t.Helper()

	var warnings []string

	cfg, err := config.Load(svcconf.LoadOptions{
		LookupEnv: envFrom(env),
		Warn:      func(msg string) { warnings = append(warnings, msg) },
	})

	return cfg, warnings, err
}

// TestSpecMatchesConfig is the parity gate: a new struct field without its
// table row, or a row addressing no field, fails here rather than silently
// producing a key no layer can set.
func TestSpecMatchesConfig(t *testing.T) {
	t.Parallel()

	if err := config.Spec().Verify(&config.Config{}); err != nil {
		t.Fatal(err)
	}
}

func TestDefaults(t *testing.T) {
	t.Parallel()

	cfg, _, err := load(t, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	want := config.Config{
		Listen:      ":8080",
		ExternalURL: "http://localhost:8080",
		LogLevel:    "info",
		LogFormat:   "text",
		OpenBao:     config.OpenBao{Mount: "pki_int"},
		CRL: config.CRL{
			Refresh:   config.DefaultCRLRefresh,
			CachePath: config.DefaultCRLCachePath,
		},
		Attest: config.Attest{Mode: config.AttestStrict},
	}
	if diff := cmp.Diff(want, cfg); diff != "" {
		t.Errorf("defaults mismatch (-want +got):\n%s", diff)
	}
}

func TestGeneratedConfigDocsAreCurrent(t *testing.T) {
	t.Parallel()
	example, reference, err := config.GeneratedDocs()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{"../../contrib/config.example.yaml": example, "../../docs/config.md": reference} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(string(want), string(got)); diff != "" {
			t.Errorf("%s is stale; run go run ./cmd/configdoc (-want +got):\n%s", path, diff)
		}
	}
}

func TestOverrides(t *testing.T) {
	t.Parallel()

	cfg, _, err := load(t, map[string]string{
		"NAILED_RA_LISTEN":                   "127.0.0.1:9000",
		"NAILED_RA_EXTERNAL_URL":             "https://trust.example.internal",
		"NAILED_RA_POSTGRES_DSN":             "postgres://ra@db/ra",
		"NAILED_RA_OPENBAO_ADDR":             "https://bao.example.internal:8200",
		"NAILED_RA_OPENBAO_TOKEN":            "tok",
		"NAILED_RA_OIDC_ISSUER":              "https://idp.example.internal",
		"NAILED_RA_CRL_REFRESH":              "90s",
		"NAILED_RA_CRL_CACHE_PATH":           "/tmp/x/crl.der",
		"NAILED_RA_ARI_EXPLANATION_URL":      "https://docs.example.internal/renew",
		"NAILED_RA_ATTEST_MODE":              "stub",
		"NAILED_RA_ATTEST_TPM_ROOTS":         "/etc/nailed-ra/tpm-roots",
		"NAILED_RA_ATTEST_APPLE_DEVELOPMENT": "true",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Listen != "127.0.0.1:9000" || cfg.ExternalURL != "https://trust.example.internal" {
		t.Errorf("listen/external_url = %q / %q", cfg.Listen, cfg.ExternalURL)
	}

	if cfg.CRL.Refresh != 90*time.Second || cfg.CRL.CachePath != "/tmp/x/crl.der" {
		t.Errorf("CRL = %+v", cfg.CRL)
	}

	if cfg.Attest.Mode != config.AttestStub || !cfg.Attest.AppleDevelopment {
		t.Errorf("Attest = %+v", cfg.Attest)
	}

	if cfg.ARIExplanationURL != "https://docs.example.internal/renew" {
		t.Errorf("ARIExplanationURL = %q", cfg.ARIExplanationURL)
	}
}

// TestCRLCacheDisabledByEmptyPath pins the EmptyIsSet row: setting the
// variable to the empty string turns disk caching off, rather than falling
// through to the default path.
func TestCRLCacheDisabledByEmptyPath(t *testing.T) {
	t.Parallel()

	cfg, _, err := load(t, map[string]string{"NAILED_RA_CRL_CACHE_PATH": ""})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.CRL.CachePath != "" {
		t.Errorf("CRL.CachePath = %q, want empty (disabled)", cfg.CRL.CachePath)
	}
}

// TestDeprecatedEnvNames pins the pre-svcconf spellings that docs/ATTESTATION.md
// still names in public: they keep working, and each one warns.
func TestDeprecatedEnvNames(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		env       map[string]string
		check     func(config.Config) bool
		wantWarns string
	}{
		"RA_ prefix":     {map[string]string{"RA_ATTEST_TPM_ROOTS": "/roots"}, func(c config.Config) bool { return c.Attest.TPMRoots == "/roots" }, "NAILED_RA_ATTEST_TPM_ROOTS"},
		"RA_ATTESTATION": {map[string]string{"RA_ATTESTATION": "stub"}, func(c config.Config) bool { return c.Attest.Mode == config.AttestStub }, "NAILED_RA_ATTEST_MODE"},
		"RA_HTTP_ADDR":   {map[string]string{"RA_HTTP_ADDR": ":9999"}, func(c config.Config) bool { return c.Listen == ":9999" }, "NAILED_RA_LISTEN"},
	}

	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, warnings, err := load(t, testCase.env)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			if !testCase.check(cfg) {
				t.Errorf("deprecated name was not honoured: %+v", cfg)
			}

			if len(warnings) != 1 || !strings.Contains(warnings[0], testCase.wantWarns) {
				t.Errorf("warnings = %v, want one naming %s", warnings, testCase.wantWarns)
			}
		})
	}
}

func TestValidationErrors(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		env  map[string]string
		want []string
	}{
		"openbao without auth": {
			env:  map[string]string{"NAILED_RA_OPENBAO_ADDR": "https://bao:8200"},
			want: []string{"openbao.token", "neither AppRole credentials"},
		},
		"attest mode": {
			env:  map[string]string{"NAILED_RA_ATTEST_MODE": "loose"},
			want: []string{"attest.mode", "must be one of: strict, stub"},
		},
		"crl refresh not a duration": {
			env:  map[string]string{"NAILED_RA_CRL_REFRESH": "soon"},
			want: []string{"decode"},
		},
		"crl refresh zero": {
			env:  map[string]string{"NAILED_RA_CRL_REFRESH": "0"},
			want: []string{"crl.refresh", "must be positive"},
		},
		"crl refresh negative": {
			env:  map[string]string{"NAILED_RA_CRL_REFRESH": "-5m"},
			want: []string{"crl.refresh", "must be positive"},
		},
		"bad external url": {
			env:  map[string]string{"NAILED_RA_EXTERNAL_URL": "not a url"},
			want: []string{"external_url", "not a valid URL"},
		},
		"bad apple development bool": {
			env:  map[string]string{"NAILED_RA_ATTEST_APPLE_DEVELOPMENT": "yep"},
			want: []string{"decode"},
		},
	}

	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, _, err := load(t, testCase.env)
			if err == nil {
				t.Fatal("expected an error")
			}

			for _, fragment := range testCase.want {
				if !strings.Contains(err.Error(), fragment) {
					t.Errorf("error %q does not mention %q", err, fragment)
				}
			}
		})
	}
}

// TestSecretsHaveNoFlags pins that no credential can be passed on the command
// line, where it would show up in ps.
func TestSecretsHaveNoFlags(t *testing.T) {
	t.Parallel()

	cfg, _, err := load(t, map[string]string{
		"NAILED_RA_OPENBAO_ADDR":      "https://bao:8200",
		"NAILED_RA_OPENBAO_TOKEN":     "tok",
		"NAILED_RA_OPENBAO_SECRET_ID": "sid",
		"NAILED_RA_POSTGRES_DSN":      "postgres://ra:pw@db/ra",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	dump := config.Spec().Redacted(cfg)
	for _, key := range []string{"openbao.token", "openbao.secret_id", "postgres_dsn"} {
		if dump[key] != "(set)" {
			t.Errorf("%s rendered as %q, want \"(set)\"", key, dump[key])
		}

		if config.Spec().FlagName(key) != "" {
			t.Errorf("%s must not be a flag", key)
		}
	}

	for key, value := range dump {
		for _, secret := range []string{"tok", "sid", "pw"} {
			if strings.Contains(value.(string), secret) {
				t.Errorf("key %q leaked %q: %v", key, secret, value)
			}
		}
	}
}
