// Command nailed-ra runs the nailed registration authority (PLAN.md):
// configuration from flags, NAILED_RA_* environment and
// /etc/nailed-ra/config.yaml, Postgres with migrate-on-boot, an OpenBao
// connection, and the ACME surface.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	api "github.com/openbao/openbao/api/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"

	"gitcode.cdek.tech/security/network/openvpn/svcconf"
	servicecli "gitcode.cdek.tech/security/network/openvpn/svcservice/cli"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/httpserver"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/logging"
	servicerun "gitcode.cdek.tech/security/network/openvpn/svcservice/run"

	"github.com/ne-bknn/nailed/ra/internal/adapter/management"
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
var commit, buildTime string

const (
	// Bound on how long a client may dribble request headers.
	readHeaderTimeout = 5 * time.Second
	// Grace period for in-flight requests after a termination signal.
	shutdownTimeout = 10 * time.Second
	// Bound on the backend probes of one /healthz call.
	healthTimeout = 5 * time.Second
)

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}

func execute(args []string, stdout, stderr io.Writer) int {
	return servicecli.Execute("nailed-ra", newRootCmd(stdout, stderr), args, stderr)
}

func newRootCmd(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   "nailed-ra",
		Short: "nailed registration authority",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return servicecli.Usage(errors.New("a subcommand is required: run | config | version"))
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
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
				return servicecli.Usage(err)
			}
			logger, err := logging.New(stderr, cfg.LogLevel, cfg.LogFormat)
			if err != nil {
				return servicecli.Usage(err)
			}
			slog.SetDefault(logger)
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return run(ctx, cfg)
		},
	}
	config.RegisterFlags(runCmd.Flags())

	root.AddCommand(runCmd,
		servicecli.VersionCommand(servicecli.BuildInfo{Name: "nailed-ra", Version: version, Commit: commit, BuildTime: buildTime}),
		servicecli.ConfigCommand(config.RegisterFlags, func(cmd *cobra.Command) (any, error) { cfg, err := loadConfig(cmd); return cfg, err }, func(value any) any { return config.Spec().Redacted(value) }),
	)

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

func run(ctx context.Context, cfg config.Config) error {
	// The redacted dump is the definitive list of what this process read.
	slog.Info("effective configuration", "config", config.Spec().Redacted(cfg))

	var err error

	var pool *pgxpool.Pool
	safeToClosePool := true
	defer func() {
		if safeToClosePool && pool != nil {
			pool.Close()
		}
	}()
	if cfg.PostgresDSN == "" {
		slog.Warn("postgres disabled: postgres_dsn empty")
	} else {
		if pool, err = openPostgres(ctx, cfg.PostgresDSN); err != nil {
			return err
		}
		// Closed after every worker and HTTP handler has stopped below.
	}

	var bao *api.Client
	if cfg.OpenBao.Addr == "" {
		slog.Warn("openbao disabled: openbao.addr empty")
	} else if bao, err = connectOpenBao(ctx, cfg.OpenBao); err != nil {
		return err
	}

	ready := false
	registry := prometheus.NewRegistry()
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "nailed_ra_build_info", Help: "Build information.", ConstLabels: prometheus.Labels{"version": version}}, func() float64 { return 1 }))
	mux := http.NewServeMux()
	httpserver.Mount(mux, registry, func() (bool, string) { return readiness(pool, bao, cfg.OIDC.Issuer, ready) })
	// Public ACME and attestation requests share this listener. Retain the
	// service's header timeout without imposing the operator endpoint's short
	// whole-request deadlines on issuance.
	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: readHeaderTimeout}
	application, err := mountACME(ctx, mux, cfg, pool, bao)
	if err != nil {
		return err
	}
	ready = application != nil
	var group servicerun.Group
	group.Add("http server", servicerun.HTTP(srv))
	if application != nil {
		group.Add("application workers", func(workerCtx context.Context) error { return application.Run(workerCtx) })
	}
	slog.Info("listening", "addr", cfg.Listen)
	stopped, runErr := group.Run(ctx, shutdownTimeout)
	if !stopped {
		safeToClosePool = false
		return errors.Join(runErr, errors.New("shutdown timed out; workers still running"))
	}
	return runErr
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
) (*app.App, error) {
	switch {
	case pool == nil || bao == nil:
		slog.WarnContext(ctx, "acme api disabled: needs postgres and openbao")
		return nil, nil
	case cfg.OIDC.Issuer == "":
		slog.WarnContext(ctx, "acme api disabled: RA_OIDC_ISSUER empty")
		return nil, nil
	}
	verifier, err := oidc.New(ctx, cfg.OIDC.Issuer, cfg.OIDC.ClientID)
	if err != nil {
		return nil, err
	}
	store, err := truststore.Load(truststore.Config{
		TPMRoots:  cfg.Attest.TPMRoots,
		AKRoots:   cfg.Attest.AKRoots,
		AppleRoot: cfg.Attest.AppleRoot,
	})
	if err != nil {
		return nil, err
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
	var central port.Management
	if cfg.Management.URL != "" {
		if central, err = management.New(cfg.Management.URL, cfg.Management.Token, cfg.OIDC.Issuer); err != nil {
			return nil, err
		}
		if err = (postgres.ManagementRepo{Pool: pool}).BindIssuer(ctx, cfg.OIDC.Issuer); err != nil {
			return nil, err
		}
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
		Management: central,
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
	slog.InfoContext(ctx, "acme api enabled", "external_url", cfg.ExternalURL)
	return a, nil
}

func migrate(ctx context.Context, dsn string) (int, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return 0, fmt.Errorf("postgres connect: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	return postgres.Migrate(ctx, conn, migrations.FS)
}

func readiness(pool *pgxpool.Pool, bao *api.Client, issuer string, mounted bool) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	defer cancel()
	if status, ok := postgresHealth(ctx, pool); !ok {
		return false, "postgres: " + status
	}
	if status, ok := openbaoHealth(ctx, bao); !ok {
		return false, "openbao: " + status
	}
	if issuer == "" {
		return false, "oidc: disabled"
	}
	if !mounted {
		return false, "acme api: disabled"
	}
	return true, ""
}

// postgresHealth is the /healthz line for Postgres: "disabled", "ok" or
// "error: ...", plus whether it counts as healthy.
func postgresHealth(ctx context.Context, pool *pgxpool.Pool) (string, bool) {
	if pool == nil {
		return "disabled", false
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
		return "disabled", false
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
