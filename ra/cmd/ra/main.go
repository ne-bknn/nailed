// Command ra runs the nailed registration authority (PLAN.md). Phase-0
// skeleton: config from env, Postgres with migrate-on-boot, OpenBao
// connection, health endpoint. The ACME surface lands in Phase 1.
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

	"github.com/ne-bknn/nailed/ra/internal/adapter/openbao"
	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/config"
	"github.com/ne-bknn/nailed/ra/migrations"
)

func main() {
	if err := run(); err != nil {
		slog.Error("ra exited", "err", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}

	var pool *pgxpool.Pool
	if cfg.PostgresDSN == "" {
		slog.Warn("postgres disabled: RA_POSTGRES_DSN empty")
	} else {
		n, err := migrate(ctx, cfg.PostgresDSN)
		if err != nil {
			return err
		}
		slog.Info("postgres migrated", "applied", n)
		if pool, err = pgxpool.New(ctx, cfg.PostgresDSN); err != nil {
			return fmt.Errorf("postgres pool: %w", err)
		}
		defer pool.Close()
	}

	var bao *api.Client
	if cfg.OpenBao.Addr == "" {
		slog.Warn("openbao disabled: RA_OPENBAO_ADDR empty")
	} else {
		apiCfg := api.DefaultConfig()
		apiCfg.Address = cfg.OpenBao.Addr
		if bao, err = api.NewClient(apiCfg); err != nil {
			return fmt.Errorf("openbao client: %w", err)
		}
		if cfg.OpenBao.Token != "" {
			bao.SetToken(cfg.OpenBao.Token)
		} else if err := openbao.LoginAppRole(ctx, bao, cfg.OpenBao.RoleID, cfg.OpenBao.SecretID); err != nil {
			return err
		}
		// EnrollmentService will consume openbao.New(bao, cfg.OpenBao.Mount)
		// once it exists (PLAN.md §10 Phase 1).
		slog.Info("openbao connected", "addr", cfg.OpenBao.Addr, "mount", cfg.OpenBao.Mount)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz(pool, bao))

	srv := &http.Server{Addr: cfg.HTTPAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	slog.Info("listening", "addr", cfg.HTTPAddr)

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

func migrate(ctx context.Context, dsn string) (int, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return 0, fmt.Errorf("postgres connect: %w", err)
	}
	defer conn.Close(context.WithoutCancel(ctx))
	return postgres.Migrate(ctx, conn, migrations.FS)
}

// healthz reports per-component health: disabled components are stated as
// such; any enabled component failing turns the response 503.
func healthz(pool *pgxpool.Pool, bao *api.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()

		components := map[string]string{}
		healthy := true

		switch {
		case pool == nil:
			components["postgres"] = "disabled"
		default:
			if err := pool.Ping(ctx); err != nil {
				components["postgres"] = "error: " + err.Error()
				healthy = false
			} else {
				components["postgres"] = "ok"
			}
		}

		switch {
		case bao == nil:
			components["openbao"] = "disabled"
		default:
			resp, err := bao.Sys().HealthWithContext(ctx)
			switch {
			case err != nil:
				components["openbao"] = "error: " + err.Error()
				healthy = false
			case resp.Sealed:
				components["openbao"] = "error: sealed"
				healthy = false
			default:
				components["openbao"] = "ok"
			}
		}

		w.Header().Set("Content-Type", "application/json")
		status := "ok"
		if !healthy {
			status = "degraded"
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":     status,
			"components": components,
		})
	}
}
