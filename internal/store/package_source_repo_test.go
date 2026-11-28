package store

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/provider/depsdev"
)

func TestPackageSourceRepoMigration(t *testing.T) {
	db := openSecretScanTestDB(t)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil {
			t.Errorf("rollback migration test: %v", err)
		}
	}()
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE package_signals (purl text PRIMARY KEY, fetched_at timestamptz NOT NULL DEFAULT now()) ON COMMIT DROP`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO package_signals (purl) VALUES ('pkg:npm/undici@7.30.1')`); err != nil {
		t.Fatal(err)
	}
	for _, direction := range []string{"up", "down", "up"} {
		script, err := migrationsFS.ReadFile("migrations/00086_package_signals_source_repo." + direction + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, string(script)); err != nil {
			t.Fatalf("%s migration: %v", direction, err)
		}
	}
	var repo string
	var fetchedAt time.Time
	if err := tx.QueryRowContext(ctx, `SELECT source_repo, fetched_at FROM package_signals`).Scan(&repo, &fetchedAt); err != nil {
		t.Fatal(err)
	}
	// Stale on purpose: the next deps.dev sync must look the row up again to
	// learn its repository.
	if repo != "" || !fetchedAt.Before(time.Now().Add(-24*time.Hour)) {
		t.Fatalf("existing row: source_repo=%q fetched_at=%s, want empty and stale", repo, fetchedAt)
	}
}

func TestListPackageSourceRepos(t *testing.T) {
	db := openSecretScanTestDB(t)
	queries := NewQueries(db)
	ctx := context.Background()
	suffix := uuid.NewString()
	withRepo := "pkg:npm/undici-" + suffix + "@7.30.1"
	withoutRepo := "pkg:npm/norepo-" + suffix + "@1.0.0"
	unknown := "pkg:npm/unknown-" + suffix + "@1.0.0"
	err := queries.UpsertPackageSignals(ctx, []depsdev.Signals{
		{Purl: withRepo, Key: depsdev.VersionKey{System: "NPM", Name: "undici-" + suffix, Version: "7.30.1"}, SourceRepo: "https://github.com/nodejs/undici"},
		{Purl: withoutRepo, Key: depsdev.VersionKey{System: "NPM", Name: "norepo-" + suffix, Version: "1.0.0"}},
	})
	if err != nil {
		t.Fatalf("UpsertPackageSignals: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM package_signals WHERE purl = ANY($1::text[])`, "{"+withRepo+","+withoutRepo+"}")
	})
	got, err := queries.ListPackageSourceRepos(ctx, []string{withRepo, withoutRepo, unknown})
	if err != nil {
		t.Fatalf("ListPackageSourceRepos: %v", err)
	}
	if want := map[string]string{withRepo: "https://github.com/nodejs/undici"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("source repos = %v, want %v", got, want)
	}

	// A refresh that no longer names a repository clears it.
	if err := queries.UpsertPackageSignals(ctx, []depsdev.Signals{
		{Purl: withRepo, Key: depsdev.VersionKey{System: "NPM", Name: "undici-" + suffix, Version: "7.30.1"}},
	}); err != nil {
		t.Fatalf("UpsertPackageSignals refresh: %v", err)
	}
	got, err = queries.ListPackageSourceRepos(ctx, []string{withRepo})
	if err != nil {
		t.Fatalf("ListPackageSourceRepos after refresh: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("source repos after refresh = %v, want none", got)
	}
}
