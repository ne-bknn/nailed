// Command nailed-ra runs the nailed registration authority (PLAN.md):
// configuration from flags, NAILED_RA_* environment and
// /etc/nailed-ra/config.yaml, Postgres with migrate-on-boot, an OpenBao
// connection, and the ACME surface.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	api "github.com/openbao/openbao/api/v2"
	"github.com/spf13/cobra"

	"gitcode.cdek.tech/security/network/openvpn/svcconf"

	"github.com/ne-bknn/nailed/ra/internal/adapter/oidc"
	"github.com/ne-bknn/nailed/ra/internal/adapter/openbao"
	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/adapter/truststore"
	"github.com/ne-bknn/nailed/ra/internal/app"
	"github.com/ne-bknn/nailed/ra/internal/config"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
	"github.com/ne-bknn/nailed/ra/migrations"
)

// version is stamped at build time (-ldflags "-X main.version=...").
var version = "dev"

const (
	// Bound on how long a client may dribble request headers.
	readHeaderTimeout = 5 * time.Second
	// Grace period for in-flight requests after a termination signal.
	shutdownTimeout = 10 * time.Second
	// Bound on the backend probes of one /healthz call.
	healthTimeout = 5 * time.Second
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		slog.Error("nailed-ra exited", "err", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "nailed-ra",
		Short:         "nailed registration authority",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.PersistentFlags().String("config", "",
		"YAML config file (default "+config.DefaultConfigFile()+" when present)")

	runCmd := &cobra.Command{
		Use:   "run",
		Short: "run the registration authority",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}

			return run(cfg)
		},
	}
	config.RegisterFlags(runCmd.Flags())

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "print the build version",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), version)

			return err
		},
	}

	root.AddCommand(runCmd, versionCmd)

	return root
}

// loadConfig resolves the configuration for run: an explicit --config wins;
// otherwise the packaged default is used when it exists.
func loadConfig(cmd *cobra.Command) (config.Config, error) {
	file, err := cmd.Flags().GetString("config")
	if err != nil {
		return config.Config{}, fmt.Errorf("config flag: %w", err)
	}

	return config.Load(svcconf.LoadOptions{
		Flags:      cmd.Flags(),
		ConfigFile: svcconf.ResolveConfigFile(file, config.DefaultConfigFile()),
	})
}

func run(cfg config.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The redacted dump is the definitive list of what this process read.
	slog.Info("effective configuration", "config", config.Spec().Redacted(cfg))

	var err error

	var pool *pgxpool.Pool
	if cfg.PostgresDSN == "" {
		slog.Warn("postgres disabled: postgres_dsn empty")
	} else {
		if pool, err = openPostgres(ctx, cfg.PostgresDSN); err != nil {
			return err
		}
		defer pool.Close()
	}

	var bao *api.Client
	if cfg.OpenBao.Addr == "" {
		slog.Warn("openbao disabled: openbao.addr empty")
	} else if bao, err = connectOpenBao(ctx, cfg.OpenBao); err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz(pool, bao))
	if err := mountACME(ctx, mux, cfg, pool, bao); err != nil {
		return err
	}

	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: readHeaderTimeout}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	slog.Info("listening", "addr", cfg.Listen)

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

// openPostgres applies pending migrations, then opens the pool the repos run
// on.
func openPostgres(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	n, err := migrate(ctx, dsn)
	if err != nil {
		return nil, err
	}
	slog.InfoContext(ctx, "postgres migrated", "applied", n)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres pool: %w", err)
	}
	return pool, nil
}

// connectOpenBao builds the API client and authenticates it: a static token
// when given, AppRole otherwise (PLAN.md §7).
func connectOpenBao(ctx context.Context, cfg config.OpenBao) (*api.Client, error) {
	apiCfg := api.DefaultConfig()
	apiCfg.Address = cfg.Addr
	bao, err := api.NewClient(apiCfg)
	if err != nil {
		return nil, fmt.Errorf("openbao client: %w", err)
	}
	if cfg.Token != "" {
		bao.SetToken(cfg.Token)
	} else if err := openbao.LoginAppRole(ctx, bao, cfg.RoleID, cfg.SecretID); err != nil {
		return nil, err
	}
	slog.InfoContext(ctx, "openbao connected", "addr", cfg.Addr, "mount", cfg.Mount)
	return bao, nil
}

// mountACME wires the ACME + portal surface onto mux. It needs every backend;
// with one missing the RA runs health-only so partial deployments stay
// inspectable.
func mountACME(
	ctx context.Context, mux *http.ServeMux, cfg config.Config, pool *pgxpool.Pool, bao *api.Client,
) error {
	switch {
	case pool == nil || bao == nil:
		slog.WarnContext(ctx, "acme api disabled: needs postgres and openbao")
		return nil
	case cfg.OIDC.Issuer == "":
		slog.WarnContext(ctx, "acme api disabled: RA_OIDC_ISSUER empty")
		return nil
	}
	verifier, err := oidc.New(ctx, cfg.OIDC.Issuer, cfg.OIDC.ClientID)
	if err != nil {
		return err
	}
	store, err := truststore.Load(truststore.Config{
		TPMRoots:  cfg.Attest.TPMRoots,
		AKRoots:   cfg.Attest.AKRoots,
		AppleRoot: cfg.Attest.AppleRoot,
	})
	if err != nil {
		return err
	}
	if cfg.Attest.TPMRoots == "" {
		slog.WarnContext(ctx, "no tpm vendor roots configured: tpm device registration will reject every ek")
	}
	// Nil selects the strict service.Attestation inside app.New; the stub
	// accepts every device-attest-01 challenge unverified (lab only).
	var validator port.ChallengeValidator
	if cfg.Attest.Mode == config.AttestStub {
		slog.WarnContext(ctx, "STUB challenge validator active: device attestation is NOT verified")
		validator = service.StubChallengeValidator{}
	}
	a := app.New(app.Config{
		ExternalURL:       cfg.ExternalURL,
		OIDCIssuer:        cfg.OIDC.Issuer,
		OIDCClientID:      cfg.OIDC.ClientID,
		CRLRefresh:        cfg.CRL.Refresh,
		CRLCachePath:      cfg.CRL.CachePath,
		ARIExplanationURL: cfg.ARIExplanationURL,
		AppleAppID:        cfg.Attest.AppleAppID,
		AppleDevelopment:  cfg.Attest.AppleDevelopment,
	}, app.Deps{
		Pool:       pool,
		CA:         openbao.New(bao, cfg.OpenBao.Mount),
		Verifier:   verifier,
		Validator:  validator,
		TrustStore: store,
	})
	mux.Handle("/acme/", a.Handler())
	mux.Handle("/portal/", a.Handler())
	// The CRL distribution point is public and unauthenticated by design
	// (PLAN.md §2): plain HTTP on the same listener, no JWS, no token.
	mux.Handle("/crl", a.Handler())
	mux.Handle("/crl.der", a.Handler())
	go func() {
		if err := a.Run(ctx); err != nil {
			slog.ErrorContext(ctx, "crl refresh loop exited", "err", err)
		}
	}()
	slog.InfoContext(ctx, "acme api enabled", "external_url", cfg.ExternalURL)
	return nil
}

func migrate(ctx context.Context, dsn string) (int, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return 0, fmt.Errorf("postgres connect: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	return postgres.Migrate(ctx, conn, migrations.FS)
}

// healthz reports per-component health: disabled components are stated as
// such; any enabled component failing turns the response 503.
func healthz(pool *pgxpool.Pool, bao *api.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), healthTimeout)
		defer cancel()

		pgStatus, pgOK := postgresHealth(ctx, pool)
		baoStatus, baoOK := openbaoHealth(ctx, bao)
		components := map[string]string{"postgres": pgStatus, "openbao": baoStatus}

		w.Header().Set("Content-Type", "application/json")
		status := "ok"
		if !pgOK || !baoOK {
			status = "degraded"
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		if err := json.NewEncoder(w).Encode(map[string]any{
			"status":     status,
			"components": components,
		}); err != nil {
			slog.ErrorContext(r.Context(), "healthz: write response", "err", err)
		}
	}
}

// postgresHealth is the /healthz line for Postgres: "disabled", "ok" or
// "error: ...", plus whether it counts as healthy.
func postgresHealth(ctx context.Context, pool *pgxpool.Pool) (string, bool) {
	if pool == nil {
		return "disabled", true
	}
	if err := pool.Ping(ctx); err != nil {
		return "error: " + err.Error(), false
	}
	return "ok", true
}

// openbaoHealth is the /healthz line for OpenBao; a sealed instance is an
// error since it cannot sign.
func openbaoHealth(ctx context.Context, bao *api.Client) (string, bool) {
	if bao == nil {
		return "disabled", true
	}
	resp, err := bao.Sys().HealthWithContext(ctx)
	switch {
	case err != nil:
		return "error: " + err.Error(), false
	case resp.Sealed:
		return "error: sealed", false
	default:
		return "ok", true
	}
}
