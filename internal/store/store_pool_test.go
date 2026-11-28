package store

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestNewAppliesTCPDeadClientDetectionDefaults(t *testing.T) {
	db := openPoolTestDB(t, poolTestDatabaseURL())
	var tcp bool
	if err := db.QueryRow(`SELECT inet_client_addr() IS NOT NULL`).Scan(&tcp); err != nil {
		t.Fatal(err)
	}
	if !tcp {
		t.Skip("TCP keepalive settings require a TCP database connection")
	}
	for setting, want := range map[string]string{
		"tcp_keepalives_idle": "30", "tcp_keepalives_interval": "10",
		"tcp_keepalives_count": "3", "tcp_user_timeout": "60000",
	} {
		var got string
		if err := db.QueryRow(`SELECT setting FROM pg_settings WHERE name=$1`, setting).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s=%q want %q", setting, got, want)
		}
	}
}

func TestNewPreservesExplicitTCPSettings(t *testing.T) {
	for _, options := range []bool{false, true} {
		t.Run(map[bool]string{false: "startup parameters", true: "options"}[options], func(t *testing.T) {
			databaseURL, err := url.Parse(poolTestDatabaseURL())
			if err != nil {
				t.Fatal(err)
			}
			query := databaseURL.Query()
			if options {
				query.Set("options", "-c tcp_keepalives_idle=90 -c tcp_keepalives_interval=20 -c tcp_keepalives_count=5 -c tcp_user_timeout=120000")
			} else {
				query.Set("tcp_keepalives_idle", "90")
				query.Set("tcp_keepalives_interval", "20")
				query.Set("tcp_keepalives_count", "5")
				query.Set("tcp_user_timeout", "120000")
			}
			databaseURL.RawQuery = query.Encode()
			db := openPoolTestDB(t, databaseURL.String())
			var tcp bool
			if err := db.QueryRow(`SELECT inet_client_addr() IS NOT NULL`).Scan(&tcp); err != nil {
				t.Fatal(err)
			}
			if !tcp {
				t.Skip("TCP keepalive settings require a TCP database connection")
			}
			for setting, want := range map[string]string{
				"tcp_keepalives_idle": "90", "tcp_keepalives_interval": "20",
				"tcp_keepalives_count": "5", "tcp_user_timeout": "120000",
			} {
				var got string
				if err := db.QueryRow(`SELECT setting FROM pg_settings WHERE name=$1`, setting).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Errorf("%s=%q want %q", setting, got, want)
				}
			}
		})
	}
}

func openPoolTestDB(t *testing.T, databaseURL string) *sql.DB {
	t.Helper()
	db, err := New(databaseURL)
	if err != nil {
		t.Skipf("database not available: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func poolTestDatabaseURL() string {
	if databaseURL := os.Getenv("HIBOU_DATABASE_URL"); databaseURL != "" {
		return databaseURL
	}
	return testDatabaseURL
}

func showSetting(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	var value string
	if err := db.QueryRow(`SELECT current_setting($1)`, name).Scan(&value); err != nil {
		t.Fatalf("current_setting(%s): %v", name, err)
	}
	return value
}

func TestNewAppliesSessionTimeoutsAndPoolLimits(t *testing.T) {
	db := openPoolTestDB(t, poolTestDatabaseURL())
	if got := showSetting(t, db, "statement_timeout"); got != "1min" {
		t.Fatalf("statement_timeout = %q, want 1min", got)
	}
	if got := showSetting(t, db, "idle_in_transaction_session_timeout"); got != "1min" {
		t.Fatalf("idle_in_transaction_session_timeout = %q, want 1min", got)
	}
	if got := db.Stats().MaxOpenConnections; got != DefaultPoolConfig.MaxOpenConns {
		t.Fatalf("MaxOpenConnections = %d, want %d", got, DefaultPoolConfig.MaxOpenConns)
	}
}

func TestNewKeepsTimeoutsSetInTheURL(t *testing.T) {
	db := openPoolTestDB(t, poolTestDatabaseURL()+"&statement_timeout=0")
	if got := showSetting(t, db, "statement_timeout"); got != "0" {
		t.Fatalf("statement_timeout = %q, want the URL's 0", got)
	}
}

func TestMigrateRestoresStatementTimeoutOnPooledConnection(t *testing.T) {
	db := openPoolTestDB(t, poolTestDatabaseURL())
	// One connection: whatever Migrate used is what the next query gets.
	db.SetMaxOpenConns(1)
	if err := Migrate(db); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if got := showSetting(t, db, "statement_timeout"); got != "1min" {
		t.Fatalf("statement_timeout after Migrate = %q, want 1min", got)
	}
}

func TestPackageSignalsCandidateTimeoutIsLocalAndCancellable(t *testing.T) {
	databaseURL, err := url.Parse(poolTestDatabaseURL())
	if err != nil {
		t.Fatal(err)
	}
	params := databaseURL.Query()
	params.Set("statement_timeout", "20ms")
	databaseURL.RawQuery = params.Encode()
	db := openPoolTestDB(t, databaseURL.String())
	db.SetMaxOpenConns(1)
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	queries := NewQueries(db)
	locker := openPoolTestDB(t, poolTestDatabaseURL())
	locker.SetMaxOpenConns(1)
	ctx := context.Background()
	lockTable := func() *sql.Tx {
		t.Helper()
		tx, err := locker.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		if _, err := tx.ExecContext(ctx, `LOCK TABLE inventory_set_components IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	tx := lockTable()
	done := make(chan error, 1)
	go func() {
		_, err := queries.ListDistinctComponentPurlsBySnapshots(ctx, []uuid.UUID{uuid.New()})
		done <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		select {
		case err := <-done:
			t.Fatalf("candidate query ended before the lock was released: %v", err)
		default:
		}
		var waiting bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
				SELECT 1 FROM pg_stat_activity
				WHERE datname=current_database() AND wait_event_type='Lock'
				  AND query LIKE '%ListDistinctComponentPurlsBySnapshots%'
				  AND pid <> pg_backend_pid()
			)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("candidate query did not reach the table lock")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(60 * time.Millisecond)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("background query inherited the 20ms session timeout: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("candidate query did not complete after releasing the lock")
	}
	if got := showSetting(t, db, "statement_timeout"); got != "20ms" {
		t.Fatalf("background query changed pooled timeout to %q", got)
	}

	tx = lockTable()
	cancelCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if _, err := queries.ListDistinctComponentPurlsBySnapshots(cancelCtx, []uuid.UUID{uuid.New()}); err == nil || cancelCtx.Err() != context.DeadlineExceeded {
		t.Fatalf("candidate query ignored caller deadline: err=%v context=%v", err, cancelCtx.Err())
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := showSetting(t, db, "statement_timeout"); got != "20ms" {
		t.Fatalf("cancelled query changed pooled timeout to %q", got)
	}
}

func TestCVEFeedTransactionKeepsPoolTimeoutAndCallerDeadline(t *testing.T) {
	databaseURL, err := url.Parse(poolTestDatabaseURL())
	if err != nil {
		t.Fatal(err)
	}
	params := databaseURL.Query()
	params.Set("statement_timeout", "20ms")
	databaseURL.RawQuery = params.Encode()
	db := openPoolTestDB(t, databaseURL.String())
	db.SetMaxOpenConns(1)
	queries := NewQueries(db)
	err = queries.withCVEFeedTransaction(context.Background(), func(ctx context.Context, tx *Queries) error {
		_, err := tx.tx.ExecContext(ctx, `SELECT pg_sleep(0.06)`)
		return err
	})
	if err != nil {
		t.Fatalf("background feed inherited the 20ms API timeout: %v", err)
	}
	if got := showSetting(t, db, "statement_timeout"); got != "20ms" {
		t.Fatalf("feed transaction changed pooled timeout to %q", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err = queries.withCVEFeedTransaction(ctx, func(ctx context.Context, tx *Queries) error {
		_, err := tx.tx.ExecContext(ctx, `SELECT pg_sleep(0.2)`)
		return err
	})
	if err == nil || ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("feed transaction ignored caller deadline: err=%v context=%v", err, ctx.Err())
	}
	if got := showSetting(t, db, "statement_timeout"); got != "20ms" {
		t.Fatalf("cancelled feed transaction changed pooled timeout to %q", got)
	}
}
