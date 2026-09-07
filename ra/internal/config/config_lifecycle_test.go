package config

import (
	"testing"
	"time"
)

func TestFromEnvCRLDefaults(t *testing.T) {
	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if cfg.CRL.Refresh != DefaultCRLRefresh {
		t.Errorf("CRL.Refresh = %s, want %s", cfg.CRL.Refresh, DefaultCRLRefresh)
	}
	if cfg.CRL.CachePath != DefaultCRLCachePath {
		t.Errorf("CRL.CachePath = %q, want %q", cfg.CRL.CachePath, DefaultCRLCachePath)
	}
	if cfg.ARIExplanationURL != "" {
		t.Errorf("ARIExplanationURL = %q, want empty", cfg.ARIExplanationURL)
	}
}

func TestFromEnvCRLOverrides(t *testing.T) {
	t.Setenv("RA_CRL_REFRESH", "90s")
	t.Setenv("RA_CRL_CACHE_PATH", "/tmp/x/crl.der")
	t.Setenv("RA_ARI_EXPLANATION_URL", "https://docs.example/renew")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if cfg.CRL.Refresh != 90*time.Second || cfg.CRL.CachePath != "/tmp/x/crl.der" {
		t.Errorf("CRL = %+v", cfg.CRL)
	}
	if cfg.ARIExplanationURL != "https://docs.example/renew" {
		t.Errorf("ARIExplanationURL = %q", cfg.ARIExplanationURL)
	}
}

func TestFromEnvCRLCacheDisabledByEmptyPath(t *testing.T) {
	t.Setenv("RA_CRL_CACHE_PATH", "")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if cfg.CRL.CachePath != "" {
		t.Errorf("CRL.CachePath = %q, want empty (disabled)", cfg.CRL.CachePath)
	}
}

func TestFromEnvCRLRefreshRejectsBadValues(t *testing.T) {
	for _, v := range []string{"soon", "0", "-5m", "10"} {
		t.Setenv("RA_CRL_REFRESH", v)
		if _, err := FromEnv(); err == nil {
			t.Errorf("RA_CRL_REFRESH=%q accepted", v)
		}
	}
}
