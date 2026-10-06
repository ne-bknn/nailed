// Package config declares the RA's configuration. The key table in spec.go is
// the single source of truth for viper keys, flags, NAILED_RA_* env vars,
// YAML paths, defaults and validation; svcconf resolves them with precedence
// flags > env > config file > defaults.
//
// Environment alone drove this once, on the argument that the deployment
// target is a container or a systemd unit either way. That stayed true and
// stopped being a reason: twenty-odd variables, three of them secrets, are
// better held in one 0640 file than in a unit's EnvironmentFile, and the
// hand-rolled parsers had begun to accrete. Environment remains a
// first-class layer, which is what containers actually need.
package config

import "time"

// Config is everything the RA needs at startup. An empty PostgresDSN or
// OpenBao.Addr leaves that component disabled — useful while the skeleton
// grows, and surfaced as such by /healthz.
type Config struct {
	// Listen is the HTTP server's listen address.
	Listen string `mapstructure:"listen" validate:"required,hostname_port"`
	// ExternalURL is the public base URL clients reach the RA at (no
	// trailing slash). Every ACME JWS "url" header is validated against it.
	ExternalURL string `mapstructure:"external_url" validate:"required,url"`
	// PostgresDSN enables Postgres when set.
	PostgresDSN string `mapstructure:"postgres_dsn"`
	LogLevel    string `mapstructure:"log_level"  validate:"oneof=debug info warn warning error"`
	LogFormat   string `mapstructure:"log_format" validate:"oneof=text json"`

	OpenBao OpenBao `mapstructure:"openbao"`
	OIDC    OIDC    `mapstructure:"oidc"`
	CRL     CRL     `mapstructure:"crl"`

	// ARIExplanationURL is the optional RFC 9773 explanationURL served with
	// renewal information.
	ARIExplanationURL string `mapstructure:"ari_explanation_url" validate:"omitempty,url"`

	Attest     Attest     `mapstructure:"attest"`
	Management Management `mapstructure:"management"`
}

// Attestation modes (docs/ATTESTATION.md §6).
const (
	// AttestStrict verifies every device-attest-01 response.
	AttestStrict = "strict"
	// AttestStub accepts unverified responses and logs a warning on each;
	// lab use only.
	AttestStub = "stub"
)

// Attest is the attestation configuration (docs/ATTESTATION.md §6).
type Attest struct {
	// Mode is AttestStrict (default) or AttestStub.
	Mode string `mapstructure:"mode" validate:"oneof=strict stub"`
	// TPMRoots is a PEM bundle file or directory of TPM vendor EK roots.
	TPMRoots string `mapstructure:"tpm_roots"`
	// AKRoots is a PEM bundle file or directory for optional tpm-statement
	// x5c chains.
	AKRoots string `mapstructure:"ak_roots"`
	// AppleRoot overrides the embedded Apple App Attest root with a PEM file.
	AppleRoot string `mapstructure:"apple_root"`
	// AppleAppID is <teamID>.<bundleID>.
	AppleAppID string `mapstructure:"apple_app_id"`
	// AppleDevelopment accepts the appattestdevelop AAGUID.
	AppleDevelopment bool `mapstructure:"apple_development"`
}

// CRL is the CRL distribution cache (docs/ATTESTATION.md §5, §6).
type CRL struct {
	// Refresh is the CA poll interval.
	Refresh time.Duration `mapstructure:"refresh" validate:"gt=0"`
	// CachePath holds the last-good DER CRL across restarts. Setting it to
	// the empty string disables disk caching — which is why its row is
	// EmptyIsSet: an explicitly empty value must not fall through to the
	// default path.
	CachePath string `mapstructure:"cache_path"`
}

// CRL defaults.
const (
	DefaultCRLRefresh   = 10 * time.Minute
	DefaultCRLCachePath = "/var/lib/nailed-ra/crl.der"
)

// OIDC is the relying-party configuration for ID-token verification.
type OIDC struct {
	// Issuer empty disables the portal API.
	Issuer   string `mapstructure:"issuer"    validate:"omitempty,url"`
	ClientID string `mapstructure:"client_id"`
}

// OpenBao is the CA connection (PLAN.md §7 auth: AppRole; a static token is
// the dev-mode escape hatch).
type OpenBao struct {
	Addr  string `mapstructure:"addr"  validate:"omitempty,url"`
	Mount string `mapstructure:"mount" validate:"required"`
	// AppRole credentials...
	RoleID   string `mapstructure:"role_id"`
	SecretID string `mapstructure:"secret_id"`
	// ...or a pre-issued token. One of the two is required when Addr is set.
	Token string `mapstructure:"token"`
}

// Management enables central VPN identity registration; empty URL keeps standalone RA operation.
type Management struct {
	URL   string `mapstructure:"url" validate:"omitempty,url"`
	Token string `mapstructure:"token"`
}
