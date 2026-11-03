package signerd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/httpserver"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

// RuntimeConfig configures the management-only listener. DSN is supplied via an
// environment variable to keep credentials out of arguments and generated files.
type RuntimeConfig struct {
	Directory                string   `json:"directory"`
	Listen                   string   `json:"listen"`
	OperatorListen           string   `json:"operator_listen"`
	PublicURL                string   `json:"public_url"`
	DatabaseEnv              string   `json:"database_env"`
	ControlIdentities        []string `json:"control_identities"`
	ServiceLifetimeSeconds   int64    `json:"service_lifetime_seconds"`
	VPNClientLifetimeSeconds int64    `json:"vpn_client_lifetime_seconds"`
	VPNServerLifetimeSeconds int64    `json:"vpn_server_lifetime_seconds"`
	CRLLifetimeSeconds       int64    `json:"crl_lifetime_seconds"`
}

// Run starts the signer and its recovery/CRL/credential-renewal worker.
func Run(ctx context.Context, cfg RuntimeConfig, log *slog.Logger) error {
	if cfg.Listen == "" || cfg.Directory == "" || cfg.DatabaseEnv == "" || cfg.PublicURL == "" {
		return ErrInvalid
	}
	if cfg.OperatorListen == "" {
		cfg.OperatorListen = "127.0.0.1:9098"
	}
	host, _, err := net.SplitHostPort(cfg.OperatorListen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("operator listener must use a loopback IP")
	}
	s, err := Open(ctx, os.Getenv(cfg.DatabaseEnv), false)
	if err != nil {
		return err
	}
	defer s.Close()
	limits := Limits{Service: time.Duration(cfg.ServiceLifetimeSeconds) * time.Second, VPNClient: time.Duration(cfg.VPNClientLifetimeSeconds) * time.Second, VPNServer: time.Duration(cfg.VPNServerLifetimeSeconds) * time.Second, CRL: time.Duration(cfg.CRLLifetimeSeconds) * time.Second}
	e, err := LoadEngine(ctx, s, cfg.Directory, limits)
	if err != nil {
		return err
	}
	certDir := filepath.Join(cfg.Directory, "services", "signer")
	cert, err := ServiceCertificate(certDir)
	if err != nil {
		return err
	}
	// Refresh the issuer list from authoritative state before loading local CRLs.
	for _, id := range []string{"management", "vpn"} {
		der, err := e.RefreshCRL(ctx, id, false)
		if err != nil {
			return err
		}
		if err = mtls.WriteFile(filepath.Join(cfg.Directory, id, "issuer.crl"), der, 0o600); err != nil {
			return err
		}
	}
	roots, lists, err := Trust(cfg.Directory)
	if err != nil {
		return err
	}
	rootCRLs := func(id string) ([]byte, error) {
		switch id {
		case "vpn-root":
			return os.ReadFile(filepath.Join(cfg.Directory, "vpn", "root.crl"))
		case "management-root":
			return os.ReadFile(filepath.Join(cfg.Directory, "management", "root.crl"))
		default:
			return nil, ErrNotFound
		}
	}
	h, err := e.Handler(HandlerConfig{ControlIdentities: cfg.ControlIdentities, CRLs: lists, RootCRLs: rootCRLs})
	if err != nil {
		return err
	}
	var current atomic.Pointer[tls.Certificate]
	current.Store(&cert)
	tlsConfig := mtls.ServerTLS(cert, roots)
	tlsConfig.Certificates = nil
	tlsConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return current.Load(), nil }
	server := &http.Server{Addr: cfg.Listen, TLSConfig: tlsConfig, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	metrics := newMetrics()
	operator := httpserver.New(cfg.OperatorListen, metrics.registry, func() (bool, string) {
		if metrics.ready.Load() {
			return true, ""
		}
		return false, "signer authority or certificate/CRL maintenance unavailable"
	})
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	operatorListener, err := net.Listen("tcp", cfg.OperatorListen)
	if err != nil {
		_ = listener.Close()
		return err
	}
	done := make(chan error, 2)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	go func() { done <- operator.Serve(operatorListener) }()
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); e.worker(runCtx, cfg, lists, certDir, &current, metrics, log) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	shutdownCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	shutdownErr := errors.Join(server.Shutdown(shutdownCtx), operator.Shutdown(shutdownCtx))
	if shutdownErr != nil {
		_ = server.Close()
		_ = operator.Close()
	}
	<-workerDone
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, context.Canceled) {
		return shutdownErr
	}
	return err
}

func (e *Engine) worker(ctx context.Context, cfg RuntimeConfig, lists *mtls.CRLs, certDir string, current *atomic.Pointer[tls.Certificate], metrics *runtimeMetrics, log *slog.Logger) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		cycle, cancel := context.WithTimeout(ctx, 30*time.Second)
		healthy := true
		if err := e.Recover(cycle); err != nil {
			healthy = false
			log.Error("signer request recovery incomplete", "error", err)
		}
		if err := e.RefreshLocalCRLs(cycle, cfg.Directory, lists); err != nil {
			healthy = false
			log.Error("CRL refresh failed", "error", err)
		}
		leaf, err := x509.ParseCertificate(current.Load().Certificate[0])
		if err == nil && time.Until(leaf.NotAfter) < leaf.NotAfter.Sub(leaf.NotBefore)/2 {
			id, _ := mtls.CertificateIdentity(leaf)
			uri, _ := id.URI()
			_, err = RenewService(cycle, cfg.PublicURL, uri, cfg.Directory, certDir, "renew-"+pki.Fingerprint(leaf.Raw)[:32])
			if err == nil {
				var certificate tls.Certificate
				certificate, err = ServiceCertificate(certDir)
				if err == nil {
					current.Store(&certificate)
				}
			}
		}
		if err != nil {
			healthy = false
			log.Error("service renewal failed", "error", err)
		}
		active, parseErr := x509.ParseCertificate(current.Load().Certificate[0])
		if parseErr != nil {
			healthy = false
		}
		e.updateMetrics(cycle, metrics, active, healthy)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ReadRuntimeConfig rejects unknown fields and trailing JSON values.
func ReadRuntimeConfig(path string) (RuntimeConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return RuntimeConfig{}, err
	}
	var cfg RuntimeConfig
	// Reuse strict JSON parsing without exposing the file contents in errors.
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		return cfg, err
	}
	allowed := map[string]bool{"directory": true, "listen": true, "operator_listen": true, "public_url": true, "database_env": true, "control_identities": true, "service_lifetime_seconds": true, "vpn_client_lifetime_seconds": true, "vpn_server_lifetime_seconds": true, "crl_lifetime_seconds": true}
	for k := range fields {
		if !allowed[k] {
			return cfg, ErrInvalid
		}
	}
	err = json.Unmarshal(raw, &cfg)
	return cfg, err
}
