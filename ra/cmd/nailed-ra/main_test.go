package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	servicecli "gitcode.cdek.tech/security/network/openvpn/svcservice/cli"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/httpserver"
)

func TestDisabledDependenciesAreLiveButNotReady(t *testing.T) {
	mux := http.NewServeMux()
	httpserver.Mount(mux, nil, func() (bool, string) { return readiness(nil, nil, "", false) })

	health := httptest.NewRecorder()
	mux.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK || health.Body.String() != "ok\n" {
		t.Fatalf("healthz = %d %q", health.Code, health.Body.String())
	}

	ready := httptest.NewRecorder()
	mux.ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if ready.Code != http.StatusServiceUnavailable || !strings.Contains(ready.Body.String(), "postgres: disabled") {
		t.Fatalf("readyz = %d %q", ready.Code, ready.Body.String())
	}
}

func TestCLIConventions(t *testing.T) {
	for _, args := range [][]string{{}, {"wat"}, {"config", "wat"}, {"version", "extra"}} {
		var out, stderr bytes.Buffer
		if code := execute(args, &out, &stderr); code != servicecli.ExitUsage {
			t.Errorf("%v exit = %d, stderr=%q", args, code, stderr.String())
		}
	}
	var out, stderr bytes.Buffer
	if code := execute([]string{"config", "show"}, &out, &stderr); code != 0 || !strings.Contains(out.String(), `"log_format": "text"`) {
		t.Fatalf("config show exit=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
}
