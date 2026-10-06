package config

import (
	"errors"
	"net/url"

	"gitcode.cdek.tech/security/network/openvpn/svcconf"
	"github.com/go-playground/validator/v10"
	"github.com/spf13/pflag"
)

// Spec is the key table. Env names derive from the keys, so attest.tpm_roots
// is NAILED_RA_ATTEST_TPM_ROOTS.
//
// The RA_ prefix and two individual variables are the pre-svcconf spelling.
// They are still read, with a deprecation warning per hit, because
// docs/ATTESTATION.md names them in public; drop them a minor release after
// that document is updated.
func Spec() *svcconf.Spec {
	return &svcconf.Spec{
		Name:             "nailed-ra",
		EnvAliasPrefixes: []string{"RA_"},
		Rows: []svcconf.Row{
			{Key: "management.url", Default: "", Help: "central management HTTPS URL; empty disables integration"},
			{Key: "management.token", Secret: true, Default: "", Help: "RA service token for management identity API"},
			{
				Key: "listen", Default: ":8080", EnvAliases: []string{"RA_HTTP_ADDR"},
				Help: "HTTP listen address",
			},
			{
				Key: "external_url", Default: "http://localhost:8080",
				Help: "public base URL clients reach the RA at (no trailing slash)",
			},
			{
				Key: "postgres_dsn", Secret: true, Default: "",
				Help: "Postgres DSN; empty disables Postgres",
			},
			{Key: "log_level", Default: "info", Help: "debug|info|warn|warning|error"},
			{Key: "log_format", Default: "text", Help: "text|json"},
			{
				Key: "openbao.addr", Default: "",
				Help: "OpenBao address; empty disables the CA connection",
			},
			{
				Key: "openbao.mount", Default: "pki_int",
				Help: "mount path of the issuing CA engine",
			},
			{
				Key: "openbao.role_id", Default: "",
				Help: "AppRole role ID",
			},
			{
				Key: "openbao.secret_id", Secret: true, Default: "",
				Help: "AppRole secret ID (env or config file only)",
			},
			{
				Key: "openbao.token", Secret: true, Default: "",
				Help: "pre-issued token, the dev-mode alternative to AppRole",
			},
			{
				Key: "oidc.issuer", Default: "",
				Help: "OIDC issuer; empty disables the portal API",
			},
			{
				Key: "oidc.client_id", Default: "",
				Help: "OIDC client ID",
			},
			{
				Key: "crl.refresh", Default: DefaultCRLRefresh,
				Help: "CA poll interval for the CRL",
			},
			{
				Key: "crl.cache_path", Default: DefaultCRLCachePath, EmptyIsSet: true,
				Help: "last-good DER CRL across restarts; empty disables disk caching",
			},
			{
				Key: "ari_explanation_url", Default: "",
				Help: "optional RFC 9773 explanationURL served with renewal information",
			},
			{
				Key: "attest.mode", Default: AttestStrict, EnvAliases: []string{"RA_ATTESTATION"},
				Help: "strict|stub (stub accepts unverified attestations; lab use only)",
			},
			{
				Key: "attest.tpm_roots", Default: "",
				Help: "PEM bundle file or directory of TPM vendor EK roots",
			},
			{
				Key: "attest.ak_roots", Default: "",
				Help: "PEM bundle file or directory for optional tpm-statement x5c chains",
			},
			{
				Key: "attest.apple_root", Default: "",
				Help: "PEM file overriding the embedded Apple App Attest root",
			},
			{
				Key: "attest.apple_app_id", Default: "",
				Help: "Apple App Attest app ID, <teamID>.<bundleID>",
			},
			{
				Key: "attest.apple_development", Default: false,
				Help: "accept the appattestdevelop AAGUID",
			},
		},
		StructRules: []svcconf.StructRule{{Type: OpenBao{}, Fn: openBaoAuth}},
		Messages: map[string]svcconf.Message{
			"openbao_auth": func(validator.FieldError) string {
				return "openbao.addr is set but neither AppRole credentials " +
					"(openbao.role_id and openbao.secret_id) nor openbao.token were given"
			},
		},
	}
}

// openBaoAuth requires credentials whenever a CA address is configured: an
// RA that can reach the CA but cannot authenticate to it fails at the first
// issuance instead of at startup.
func openBaoAuth(structLevel validator.StructLevel) {
	bao, ok := structLevel.Current().Interface().(OpenBao)
	if !ok || bao.Addr == "" {
		return
	}

	hasAppRole := bao.RoleID != "" && bao.SecretID != ""
	if !hasAppRole && bao.Token == "" {
		structLevel.ReportError(bao.Token, "token", "Token", "openbao_auth", "")
	}
}

// RegisterFlags declares the table's flags on the given set.
func RegisterFlags(flags *pflag.FlagSet) { Spec().RegisterFlags(flags) }

// DefaultConfigFile is where the packaged install keeps its settings.
func DefaultConfigFile() string { return Spec().DefaultConfigFile() }

// Load resolves the configuration with precedence flags > env > file >
// defaults, decodes it, and validates it.
func Load(opts svcconf.LoadOptions) (Config, error) {
	var cfg Config

	if err := Spec().Load(&cfg, opts); err != nil {
		return cfg, err
	}
	if cfg.Management.URL != "" || cfg.Management.Token != "" {
		if cfg.Management.URL == "" || cfg.Management.Token == "" || cfg.OIDC.Issuer == "" {
			return cfg, errors.New("management integration requires URL, token and OIDC issuer")
		}
		if err := validateManagementURL(cfg.Management.URL); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func validateManagementURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid management URL")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return errors.New("management URL requires HTTPS")
	}
	return nil
}
