// Package config loads the RA's configuration from the environment. Plain env
// vars, no config framework: the deployment target is a container/systemd
// unit either way.
package config

import (
	"errors"
	"os"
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
}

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
	}
	if cfg.OpenBao.Addr != "" {
		hasAppRole := cfg.OpenBao.RoleID != "" && cfg.OpenBao.SecretID != ""
		if !hasAppRole && cfg.OpenBao.Token == "" {
			return Config{}, errors.New(
				"config: RA_OPENBAO_ADDR set but neither approle credentials nor RA_OPENBAO_TOKEN given")
		}
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
