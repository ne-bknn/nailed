package postgres_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/testutil"
	"github.com/ne-bknn/nailed/ra/migrations"
)

func TestMain(m *testing.M) {
	testutil.EnsureContainerEnv()
	os.Exit(m.Run())
}

func TestMigrate(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: needs a container runtime")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	conn := startPostgres(t, ctx)

	n, err := postgres.Migrate(ctx, conn, migrations.FS)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if n < 1 {
		t.Fatalf("applied %d migrations, want >= 1", n)
	}

	again, err := postgres.Migrate(ctx, conn, migrations.FS)
	if err != nil {
		t.Fatalf("re-run Migrate: %v", err)
	}
	if again != 0 {
		t.Errorf("re-run applied %d migrations, want 0", again)
	}

	var recorded int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&recorded); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if recorded != n {
		t.Errorf("schema_migrations has %d rows, want %d", recorded, n)
	}

	t.Run("eab single-use consume", func(t *testing.T) {
		// The PLAN.md §6 atomic-consume contract the EABRepo will rely on.
		_, err := conn.Exec(ctx, `INSERT INTO eab_credentials (key_id, hmac_key, subject, tier, expires_at)
			VALUES ('k1', '\x00'::bytea, 'alice', 'tier1', now() + interval '5 minutes')`)
		if err != nil {
			t.Fatalf("insert credential: %v", err)
		}
		consume := `UPDATE eab_credentials SET consumed_at = now() WHERE key_id = 'k1' AND consumed_at IS NULL`
		first, err := conn.Exec(ctx, consume)
		if err != nil {
			t.Fatalf("first consume: %v", err)
		}
		if first.RowsAffected() != 1 {
			t.Errorf("first consume affected %d rows, want 1", first.RowsAffected())
		}
		second, err := conn.Exec(ctx, consume)
		if err != nil {
			t.Fatalf("second consume: %v", err)
		}
		if second.RowsAffected() != 0 {
			t.Errorf("second consume affected %d rows, want 0", second.RowsAffected())
		}
	})

	t.Run("order requires account", func(t *testing.T) {
		_, err := conn.Exec(ctx, `INSERT INTO acme_orders (id, account_id, identifiers, state, expires_at)
			VALUES ('o1', 'no-such-account', '[]'::jsonb, 'pending', now())`)
		if err == nil || !strings.Contains(err.Error(), "foreign key") {
			t.Errorf("err = %v, want foreign key violation", err)
		}
	})

	t.Run("tier check constraint", func(t *testing.T) {
		_, err := conn.Exec(ctx, `INSERT INTO acme_accounts (id, jwk, thumbprint, subject, tier, status)
			VALUES ('a1', '{}'::jsonb, 'tp1', 'alice', 'tier9', 'valid')`)
		if err == nil || !strings.Contains(err.Error(), "check constraint") {
			t.Errorf("err = %v, want check constraint violation", err)
		}
	})
}

func startPostgres(t *testing.T, ctx context.Context) *pgx.Conn {
	t.Helper()
	image := os.Getenv("NAILED_TEST_POSTGRES_IMAGE")
	if image == "" {
		image = "docker.io/library/postgres:18"
	}
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			ExposedPorts: []string{"5432/tcp"},
			Env: map[string]string{
				"POSTGRES_USER":     "ra",
				"POSTGRES_PASSWORD": "ra",
				"POSTGRES_DB":       "ra",
			},
			WaitingFor: wait.ForAll(
				wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
				wait.ForListeningPort("5432/tcp"),
			).WithStartupTimeoutDefault(60 * time.Second),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("start postgres container: %v", err)
	}
	endpoint, err := ctr.PortEndpoint(ctx, "5432/tcp", "")
	if err != nil {
		t.Fatalf("container endpoint: %v", err)
	}

	dsn := fmt.Sprintf("postgres://ra:ra@%s/ra?sslmode=disable", endpoint)
	var conn *pgx.Conn
	for attempt := 0; ; attempt++ {
		conn, err = pgx.Connect(ctx, dsn)
		if err == nil {
			break
		}
		if attempt >= 20 {
			t.Fatalf("connect: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	return conn
}
