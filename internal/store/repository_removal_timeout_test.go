package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestRepositoryRemovalStatementTimeoutIsTransactionLocal(t *testing.T) {
	db := openSecretScanTestDB(t)
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	var before string
	if err := conn.QueryRowContext(ctx, `SHOW statement_timeout`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// A missing repository still exercises the transaction-local setting.
	if err := NewQueries(db).WithTx(tx).DeleteRepository(ctx, uuid.New()); err != nil {
		t.Fatal(err)
	}
	var during bool
	if err := tx.QueryRowContext(ctx, `SELECT current_setting('statement_timeout')::interval = interval '15 minutes'`).Scan(&during); err != nil || !during {
		t.Fatalf("removal timeout must be 15 minutes: %v err=%v", during, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := conn.QueryRowContext(ctx, `SHOW statement_timeout`).Scan(&after); err != nil || after != before {
		t.Fatalf("pool timeout changed: before=%q after=%q err=%v", before, after, err)
	}
}
