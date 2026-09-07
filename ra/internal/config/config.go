// Package config loads the RA's configuration from the environment. Plain env
// vars, no config framework: the deployment target is a container/systemd
// unit either way.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

// Config is everything the RA needs at startup. Empty PostgresDSN or
// OpenBao.Addr leaves that component disabled — useful while the skeleton
// grows, and surfaced as such by /healthz.
type Config struct {
	// HTTPAddr is the listen address for the HTTP server (RA_HTTP_ADDR).
	HTTPAddr string
	// ExternalURL is the public base URL clients reach the RA at
	// (RA_EXTERNAL_URL, no trailing slash). Every ACME JWS "url" header is
	// validated against it.
	ExternalURL string
	// PostgresDSN enables Postgres when set (RA_POSTGRES_DSN).
	PostgresDSN string
	OpenBao     OpenBao
	OIDC        OIDC
	CRL         CRL
	// ARIExplanationURL is the optional RFC 9773 explanationURL served with
	// renewal information (RA_ARI_EXPLANATION_URL).
	ARIExplanationURL string
	Attest            Attest
}

// Attestation modes (RA_ATTESTATION, docs/ATTESTATION.md §6).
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
	Mode string
	// TPMRoots is a PEM bundle file or directory of TPM vendor EK roots
	// (RA_ATTEST_TPM_ROOTS).
	TPMRoots string
	// AKRoots is a PEM bundle file or directory for optional tpm-statement
	// x5c chains (RA_ATTEST_AK_ROOTS).
	AKRoots string
	// AppleRoot overrides the embedded Apple App Attest root with a PEM
	// file (RA_ATTEST_APPLE_ROOT).
	AppleRoot string
	// AppleAppID is <teamID>.<bundleID> (RA_ATTEST_APPLE_APP_ID).
	AppleAppID string
	// AppleDevelopment accepts the appattestdevelop AAGUID
	// (RA_ATTEST_APPLE_DEVELOPMENT=true).
	AppleDevelopment bool
}

// CRL is the CRL distribution cache (docs/ATTESTATION.md §5, §6).
type CRL struct {
	// Refresh is the CA poll interval (RA_CRL_REFRESH, default 10m).
	Refresh time.Duration
	// CachePath holds the last-good DER CRL across restarts
	// (RA_CRL_CACHE_PATH, default /var/lib/nailed-ra/crl.der; set to the
	// empty string to disable disk caching).
	CachePath string
}

// CRL defaults.
const (
	DefaultCRLRefresh   = 10 * time.Minute
	DefaultCRLCachePath = "/var/lib/nailed-ra/crl.der"
)

// OIDC is the relying-party configuration for ID-token verification.
type OIDC struct {
	Issuer   string // RA_OIDC_ISSUER; empty disables the portal API
	ClientID string // RA_OIDC_CLIENT_ID
}

// OpenBao is the CA connection (PLAN.md §7 auth: AppRole; a static token is
// the dev-mode escape hatch).
type OpenBao struct {
	Addr  string // RA_OPENBAO_ADDR
	Mount string // RA_OPENBAO_MOUNT, default "pki_int"
	// AppRole credentials (RA_OPENBAO_ROLE_ID / RA_OPENBAO_SECRET_ID)...
	RoleID   string
	SecretID string
	// ...or a pre-issued token (RA_OPENBAO_TOKEN). One of the two is required
	// when Addr is set.
	Token string
}

// FromEnv builds a Config from the environment.
func FromEnv() (Config, error) {
	cfg := Config{
		HTTPAddr:    envOr("RA_HTTP_ADDR", ":8080"),
		ExternalURL: envOr("RA_EXTERNAL_URL", "http://localhost:8080"),
		PostgresDSN: os.Getenv("RA_POSTGRES_DSN"),
		OIDC: OIDC{
			Issuer:   os.Getenv("RA_OIDC_ISSUER"),
			ClientID: os.Getenv("RA_OIDC_CLIENT_ID"),
		},
		OpenBao: OpenBao{
			Addr:     os.Getenv("RA_OPENBAO_ADDR"),
			Mount:    envOr("RA_OPENBAO_MOUNT", "pki_int"),
			RoleID:   os.Getenv("RA_OPENBAO_ROLE_ID"),
			SecretID: os.Getenv("RA_OPENBAO_SECRET_ID"),
			Token:    os.Getenv("RA_OPENBAO_TOKEN"),
		},
		CRL: CRL{
			CachePath: envOrPresent("RA_CRL_CACHE_PATH", DefaultCRLCachePath),
		},
		ARIExplanationURL: os.Getenv("RA_ARI_EXPLANATION_URL"),
		Attest: Attest{
			Mode:       envOr("RA_ATTESTATION", AttestStrict),
			TPMRoots:   os.Getenv("RA_ATTEST_TPM_ROOTS"),
			AKRoots:    os.Getenv("RA_ATTEST_AK_ROOTS"),
			AppleRoot:  os.Getenv("RA_ATTEST_APPLE_ROOT"),
			AppleAppID: os.Getenv("RA_ATTEST_APPLE_APP_ID"),
		},
	}
	refresh, err := envDuration("RA_CRL_REFRESH", DefaultCRLRefresh)
	if err != nil {
		return Config{}, err
	}
	cfg.CRL.Refresh = refresh
	if cfg.OpenBao.Addr != "" {
		hasAppRole := cfg.OpenBao.RoleID != "" && cfg.OpenBao.SecretID != ""
		if !hasAppRole && cfg.OpenBao.Token == "" {
			return Config{}, errors.New(
				"config: RA_OPENBAO_ADDR set but neither approle credentials nor RA_OPENBAO_TOKEN given")
		}
	}
	if cfg.Attest.Mode != AttestStrict && cfg.Attest.Mode != AttestStub {
		return Config{}, fmt.Errorf("config: RA_ATTESTATION must be %q or %q, got %q",
			AttestStrict, AttestStub, cfg.Attest.Mode)
	}
	if v := os.Getenv("RA_ATTEST_APPLE_DEVELOPMENT"); v != "" {
		dev, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("config: RA_ATTEST_APPLE_DEVELOPMENT: %w", err)
		}
		cfg.Attest.AppleDevelopment = dev
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envOrPresent is envOr where an explicitly empty value is kept: setting the
// variable to "" disables the feature instead of selecting the default.
func envOrPresent(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

// envDuration parses a Go duration ("10m", "1h30m"); unset or empty means
// fallback, a non-positive value is an error.
func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("config: %s: %w", key, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("config: %s must be positive, got %s", key, d)
	}
	return d, nil
}
