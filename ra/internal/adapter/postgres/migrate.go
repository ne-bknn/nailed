// Package postgres holds the RA's Postgres adapters: the migration runner now,
// the PLAN.md §4 repositories as they land.
package postgres

import (
	"context"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// advisoryLockKey serializes concurrent migrators (two RA replicas starting at
// once). Arbitrary but stable.
const advisoryLockKey int64 = 0x6e61696c6564 // "nailed"

type migration struct {
	version int
	name    string
	sql     string
}

// Migrate applies pending migrations from fsys in version order and returns
// how many were applied. Files are named NNNN_description.sql; each migration
// runs in its own transaction together with its schema_migrations record, so a
// failure leaves the schema at the last fully-applied version.
func Migrate(ctx context.Context, conn *pgx.Conn, fsys fs.FS) (int, error) {
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    integer PRIMARY KEY,
		name       text NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return 0, fmt.Errorf("migrate: ensure schema_migrations: %w", err)
	}

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", advisoryLockKey); err != nil {
		return 0, fmt.Errorf("migrate: acquire lock: %w", err)
	}
	// The session ends with the connection; an unlock failure changes nothing.
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", advisoryLockKey)
	}()

	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return 0, err
	}

	pending, err := load(fsys, applied)
	if err != nil {
		return 0, err
	}

	for _, m := range pending {
		if err := apply(ctx, conn, m); err != nil {
			return 0, err
		}
	}
	return len(pending), nil
}

// appliedMigrations reads schema_migrations as version → file name.
func appliedMigrations(ctx context.Context, conn *pgx.Conn) (map[int]string, error) {
	rows, err := conn.Query(ctx, "SELECT version, name FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("migrate: read applied: %w", err)
	}
	applied := map[int]string{}
	for rows.Next() {
		var v int
		var n string
		if err = rows.Scan(&v, &n); err != nil {
			return nil, fmt.Errorf("migrate: scan applied: %w", err)
		}
		applied[v] = n
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("migrate: read applied: %w", err)
	}
	return applied, nil
}

// load reads and validates the migration files, returning the unapplied ones
// in version order.
func load(fsys fs.FS, applied map[int]string) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("migrate: read dir: %w", err)
	}

	seen := map[int]string{}
	var pending []migration
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(e.Name(), "_")
		version, convErr := strconv.Atoi(prefix)
		if !ok || convErr != nil {
			return nil, fmt.Errorf("migrate: %s: name is not NNNN_description.sql", e.Name())
		}
		if prev, dup := seen[version]; dup {
			return nil, fmt.Errorf("migrate: duplicate version %d (%s, %s)", version, prev, e.Name())
		}
		seen[version] = e.Name()

		if prevName, done := applied[version]; done {
			if prevName != e.Name() {
				return nil, fmt.Errorf("migrate: version %d applied as %q but file is %q", version, prevName, e.Name())
			}
			continue
		}
		sqlBytes, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("migrate: read %s: %w", e.Name(), err)
		}
		pending = append(pending, migration{version: version, name: e.Name(), sql: string(sqlBytes)})
	}

	// An applied version with no corresponding file means the binary is older
	// than the database — refuse to run against a schema we don't know.
	for v, n := range applied {
		if _, ok := seen[v]; !ok {
			return nil, fmt.Errorf("migrate: database has %q (version %d) unknown to this binary", n, v)
		}
	}

	sort.Slice(pending, func(i, j int) bool { return pending[i].version < pending[j].version })
	return pending, nil
}

func apply(ctx context.Context, conn *pgx.Conn, m migration) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("migrate: %s: begin: %w", m.name, err)
	}
	// Rollback after a successful Commit is a no-op error by contract.
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	// Simple protocol: migration files hold multiple statements.
	if _, err := tx.Exec(ctx, m.sql, pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("migrate: %s: %w", m.name, err)
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO schema_migrations (version, name) VALUES ($1, $2)", m.version, m.name); err != nil {
		return fmt.Errorf("migrate: %s: record: %w", m.name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("migrate: %s: commit: %w", m.name, err)
	}
	return nil
}
