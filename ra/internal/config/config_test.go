package config

import "testing"

func TestFromEnvDefaults(t *testing.T) {
	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q, want :8080", cfg.HTTPAddr)
	}
	if cfg.OpenBao.Mount != "pki_int" {
		t.Errorf("OpenBao.Mount = %q, want pki_int", cfg.OpenBao.Mount)
	}
}

func TestFromEnvOpenBaoNeedsAuth(t *testing.T) {
	t.Setenv("RA_OPENBAO_ADDR", "http://127.0.0.1:8200")
	if _, err := FromEnv(); err == nil {
		t.Fatal("FromEnv with addr but no auth: want error")
	}
	t.Setenv("RA_OPENBAO_TOKEN", "tok")
	if _, err := FromEnv(); err != nil {
		t.Fatalf("FromEnv with token: %v", err)
	}
}
