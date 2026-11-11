// Vpn-ra is the target RA runtime: enrollment grants and signing authority come only from control.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/gateway"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/signerclient"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ne-bknn/nailed/ra/internal/adapter/control"
	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/adapter/truststore"
	"github.com/ne-bknn/nailed/ra/internal/app"
	"github.com/ne-bknn/nailed/ra/migrations"
)

type config struct {
	Listen          string `json:"listen"`
	ExternalURL     string `json:"external_url"`
	Certificate     string `json:"certificate"`
	Key             string `json:"key"`
	DSNFile         string `json:"dsn_file"`
	ControlURL      string `json:"control_url"`
	ControlIdentity string `json:"control_identity"`
	PortalURL       string `json:"portal_url"`
	GatewayID       string `json:"gateway_id"`
	TrustDir        string `json:"trust_dir"`
	ServiceDir      string `json:"service_dir"`
	SignerURL       string `json:"signer_url"`
	SignerIdentity  string `json:"signer_identity"`
	VPNCRLPath      string `json:"vpn_crl_path"`
	TPMRoots        string `json:"tpm_roots"`
	AKRoots         string `json:"ak_roots"`
	AppleAppID      string `json:"apple_app_id"`
}

var version = "dev"
var commit = "unknown"
var buildTime = "unknown"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Printf("vpn-ra %s commit=%s built=%s\n", version, commit, buildTime)
		return
	}
	path := flag.String("config", "/etc/vpn/ra.json", "target RA configuration")
	flag.Parse()
	if e := run(*path); e != nil {
		slog.Error("RA stopped", "error", e)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, e := readConfig(path)
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	pool, e := openDatabase(ctx, cfg)
	if e != nil {
		return e
	}
	defer pool.Close()
	runtime, identity, e := openIdentity(cfg)
	if e != nil {
		return e
	}
	trust, e := truststore.Load(truststore.Config{TPMRoots: cfg.TPMRoots, AKRoots: cfg.AKRoots})
	if e != nil {
		return e
	}
	authority := &control.Client{URL: cfg.ControlURL, Identity: cfg.ControlIdentity, Runtime: runtime}
	application := app.New(app.Config{
		ExternalURL: cfg.ExternalURL, ControlURL: cfg.PortalURL, GatewayID: cfg.GatewayID,
		RAID: identity.Instance, CRLCachePath: cfg.VPNCRLPath + ".cache", AppleAppID: cfg.AppleAppID,
	}, app.Deps{Pool: pool, CA: authority, Verifier: authority, Authority: authority, TrustStore: trust})
	server := &http.Server{
		Addr: cfg.Listen, Handler: application.Handler(), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: headerTimeout, ReadTimeout: requestTimeout, WriteTimeout: requestTimeout,
		IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaderBytes,
	}
	done := make(chan error, 2)
	maintenance := make(chan struct{})
	go func() { done <- server.ListenAndServeTLS(cfg.Certificate, cfg.Key) }()
	applicationDone := make(chan struct{})
	go func() { defer close(applicationDone); done <- application.Run(ctx) }()
	go func() { defer close(maintenance); runtime.Run(ctx) }()
	select {
	case e = <-done:
	case <-ctx.Done():
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	_ = server.Shutdown(shutdown)
	<-maintenance
	<-applicationDone
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}

func readConfig(path string) (config, error) {
	f, e := os.Open(path) //nolint:gosec // Operator-selected configuration path; no request-controlled file access.
	if e != nil {
		return config{}, e
	}
	var cfg config
	e = gateway.Decode(f, maxConfigSize, &cfg)
	_ = f.Close()
	if e != nil {
		return config{}, e
	}
	if cfg.Listen == "" || cfg.GatewayID == "" || cfg.VPNCRLPath == "" ||
		!strings.HasPrefix(cfg.ExternalURL, "https://") || !strings.HasPrefix(cfg.PortalURL, "https://") {
		return config{}, errors.New("public HTTPS URLs, gateway, listener and VPN CRL path required")
	}
	return cfg, nil
}

func openDatabase(ctx context.Context, cfg config) (*pgxpool.Pool, error) {
	raw, e := os.ReadFile(cfg.DSNFile)
	if e != nil {
		return nil, e
	}
	pc, e := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if e != nil {
		return nil, errors.New("invalid RA database configuration")
	}
	if pc.ConnConfig.TLSConfig == nil || pc.ConnConfig.TLSConfig.InsecureSkipVerify || len(pc.ConnConfig.Fallbacks) > 0 {
		return nil, errors.New("RA PostgreSQL requires sslmode=verify-full")
	}
	connection, e := pgx.ConnectConfig(ctx, pc.ConnConfig)
	if e != nil {
		return nil, e
	}
	_, e = postgres.Migrate(ctx, connection, migrations.FS)
	_ = connection.Close(ctx)
	if e != nil {
		return nil, e
	}
	pool, e := pgxpool.NewWithConfig(ctx, pc)
	if e != nil {
		return nil, e
	}

	return pool, nil
}

func openIdentity(cfg config) (*signerclient.ServiceRuntime, mtls.Identity, error) {
	runtime, e := signerclient.OpenService(cfg.TrustDir, cfg.ServiceDir, cfg.SignerURL, cfg.SignerIdentity)
	if e != nil {
		return nil, mtls.Identity{}, e
	}
	runtime.VPNCRLPath = cfg.VPNCRLPath
	certificate := runtime.Certificate()
	leaf, e := x509.ParseCertificate(certificate.Certificate[0])
	if e != nil {
		return nil, mtls.Identity{}, e
	}
	identity, e := mtls.CertificateIdentity(leaf)
	if e != nil {
		return nil, mtls.Identity{}, e
	}
	if identity.Service != "ra" {
		return nil, mtls.Identity{}, errors.New("RA service identity required")
	}
	expected, e := mtls.ParseIdentity(cfg.ControlIdentity)
	if e != nil || expected.Service != "control" || expected.Installation != identity.Installation {
		return nil, mtls.Identity{}, errors.New("same-installation control identity required")
	}
	return runtime, identity, nil
}

const (
	maxConfigSize   = 1 << 20
	maxHeaderBytes  = 32 << 10
	headerTimeout   = 5 * time.Second
	requestTimeout  = 60 * time.Second
	idleTimeout     = 30 * time.Second
	shutdownTimeout = 10 * time.Second
)
