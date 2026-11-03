package signerd

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ne-bknn/nailed/signerd/migrations"
)

// Store exclusively owns the signer database.
type Store struct{ pool *pgxpool.Pool }

// Open requires verified PostgreSQL TLS. Insecure mode is exclusively for local
// disposable test databases and must never be enabled by the runtime command.
func Open(ctx context.Context, dsn string, insecureLocal bool) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid signer database configuration")
	}
	if !insecureLocal {
		if cfg.ConnConfig.TLSConfig == nil || cfg.ConnConfig.TLSConfig.InsecureSkipVerify || len(cfg.ConnConfig.Fallbacks) > 0 {
			return nil, errors.New("signer PostgreSQL requires sslmode=verify-full")
		}
	} else {
		hosts := []string{cfg.ConnConfig.Host}
		for _, f := range cfg.ConnConfig.Fallbacks {
			hosts = append(hosts, f.Host)
		}
		for _, h := range hosts {
			ip, e := netip.ParseAddr(h)
			if !filepath.IsAbs(h) && h != "localhost" && (e != nil || !ip.IsLoopback()) {
				return nil, errors.New("insecure database must be local")
			}
		}
	}
	cfg.MaxConns = 10
	cfg.ConnConfig.ConnectTimeout = 10 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	s := &Store{pool: pool}
	if err = pool.Ping(ctx); err == nil {
		err = s.migrate(ctx)
	}
	if err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

// Close drains the database pool.
func (s *Store) Close() { s.pool.Close() }
func (s *Store) tx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(c)
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) migrate(ctx context.Context) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7182084622)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS signer_schema(version INTEGER PRIMARY KEY)`); err != nil {
			return err
		}
		var version int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version),0) FROM signer_schema`).Scan(&version); err != nil {
			return err
		}
		files := []string{"0001_init.sql", "0002_recovery.sql"}
		if version > len(files) {
			return errors.New("unsupported signer schema")
		}
		for i := version; i < len(files); i++ {
			raw, err := migrations.FS.ReadFile(files[i])
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, string(raw), pgx.QueryExecModeSimpleProtocol); err != nil {
				return fmt.Errorf("signer migration %d: %w", i+1, err)
			}
			if _, err = tx.Exec(ctx, `INSERT INTO signer_schema(version) VALUES($1)`, i+1); err != nil {
				return err
			}
		}
		return nil
	})
}

// Issuer binds provisioned key material to its immutable ledger identity.
type Issuer struct {
	ID           string
	Certificate  *x509.Certificate
	Key          crypto.Signer
	KeyReference string
}

// RegisterInstallation refuses attaching existing state to different trust roots.
func (s *Store) RegisterInstallation(ctx context.Context, id, rootsDigest string) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO installation(id,roots_digest) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, rootsDigest); err != nil {
			return err
		}
		var a, b string
		if err := tx.QueryRow(ctx, `SELECT id,roots_digest FROM installation`).Scan(&a, &b); err != nil {
			return err
		}
		if a != id || b != rootsDigest {
			return ErrConflict
		}
		return nil
	})
}
