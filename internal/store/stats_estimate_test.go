package store

import (
	"context"
	"testing"
)

// The storage page's figures come from the planner's row estimates for the
// large tables. Once a table is analyzed the estimate follows the real
// count, and the small tables stay exact.
func TestStatsEstimatesFollowAnalyzedTables(t *testing.T) {
	db, queries := openInventoryTestDB(t)
	ctx := context.Background()
	snapshot := createSnapshotForStatusTest(t, ctx, queries, SnapshotStatusComplete)
	if _, err := queries.CreateVulnerability(ctx, findingParams(snapshot, uniqueStoreTestName(t, "fp"), "estimate", "high", "detected")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `ANALYZE snapshot_findings, inventory_set_components, inventory_set_edges`); err != nil {
		t.Fatal(err)
	}

	findings, err := queries.FindingStatsEstimate(ctx)
	if err != nil {
		t.Fatalf("finding estimate: %v", err)
	}
	if findings.Findings < 1 || findings.SnapshotRows < 1 {
		t.Errorf("finding estimate after ANALYZE: %+v", findings)
	}

	sets, err := queries.InventorySetStatsEstimate(ctx)
	if err != nil {
		t.Fatalf("inventory estimate: %v", err)
	}
	if sets.Sets < 0 || sets.ComponentRows < 0 || sets.EdgeRows < 0 || sets.SnapshotsWithInventory < 0 {
		t.Errorf("inventory estimate holds a negative figure: %+v", sets)
	}
}
