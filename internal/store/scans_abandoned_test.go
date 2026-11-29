package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// A scan left running by a process that died blocks every later scan of its
// snapshot until it is cancelled; a scan that is merely in progress is not
// touched.
func TestCancelAbandonedScansUnblocksTheSnapshot(t *testing.T) {
	db, queries := openInventoryTestDB(t)
	ctx := context.Background()
	stuck := createSnapshotForStatusTest(t, ctx, queries, SnapshotStatusComplete)
	live := createSnapshotForStatusTest(t, ctx, queries, SnapshotStatusComplete)
	create := func(snapshot uuid.UUID) (dbgen.Scan, error) {
		return queries.CreateScan(ctx, dbgen.CreateScanParams{SnapshotID: snapshot, Status: "running", ProvidersRequested: []string{"osv"}, TriggeredBy: "system"})
	}

	abandoned, err := create(stuck)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE scans SET started_at = now() - interval '3 hours', created_at = now() - interval '3 hours' WHERE id = $1`, abandoned.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scan_providers (scan_id, provider, status) VALUES ($1, 'osv', 'running')`, abandoned.ID); err != nil {
		t.Fatal(err)
	}
	inProgress, err := create(live)
	if err != nil {
		t.Fatal(err)
	}
	// While the abandoned scan is "running", its snapshot cannot be scanned.
	if _, err := create(stuck); err == nil {
		t.Fatal("a second unfinished scan of the same snapshot was accepted")
	}

	if _, err := queries.CancelAbandonedScans(ctx, time.Hour, "cancelled: abandoned"); err != nil {
		t.Fatal(err)
	}
	status := func(id uuid.UUID) (string, string) {
		t.Helper()
		row, err := queries.db.GetScanByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return row.Status, row.ErrorMessage
	}
	if got, detail := status(abandoned.ID); got != "cancelled" || detail != "cancelled: abandoned" {
		t.Fatalf("abandoned scan: status %q detail %q", got, detail)
	}
	var providerStatus string
	if err := db.QueryRowContext(ctx, `SELECT status::text FROM scan_providers WHERE scan_id = $1`, abandoned.ID).Scan(&providerStatus); err != nil || providerStatus != "cancelled" {
		t.Fatalf("abandoned scan's provider row: %q %v", providerStatus, err)
	}
	if got, _ := status(inProgress.ID); got != "running" {
		t.Fatalf("a scan in progress was cancelled: %q", got)
	}
	// The snapshot can be scanned again.
	if _, err := create(stuck); err != nil {
		t.Fatalf("snapshot still blocked after its abandoned scan was cancelled: %v", err)
	}

	// And only completed scans count as "last scanned".
	if _, err := db.ExecContext(ctx, `UPDATE scans SET status='complete', completed_at = now() WHERE id = $1`, inProgress.ID); err != nil {
		t.Fatal(err)
	}
	times, err := queries.LastCompletedScanTimes(ctx, []uuid.UUID{stuck, live})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := times[live]; !ok {
		t.Error("completed scan missing from the last scan times")
	}
	if _, ok := times[stuck]; ok {
		t.Error("a snapshot with no completed scan must have no last scan time")
	}
}
