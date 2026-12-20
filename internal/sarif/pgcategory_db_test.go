package sarif

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/store"
)

func TestPGCategoryHistoryStore_BackfillAndFacets(t *testing.T) {
	dsn := os.Getenv("HIBOU_TEST_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("HIBOU_DATABASE_URL")
	}
	if dsn == "" {
		t.Skip("HIBOU_TEST_DATABASE_URL / HIBOU_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := store.New(dsn)
	if err != nil {
		t.Skipf("database not available: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := store.Migrate(db); err != nil {
		t.Fatalf("store.Migrate: %v", err)
	}

	pg := NewPGCategoryHistoryStore(db)
	orgID := "cat-org-" + time.Now().Format("20060102150405.000000000")

	rows := []CategoryOccurrence{
		{RepoID: "r1", FindingType: "sast", Fingerprint: "fp-pin", SnapshotID: "s1", Category: CategoryReliability, MappingRevision: 1, RuleID: "acme/R1", Producer: "fouine", PackDigest: "p1", ProducerVerified: true},
		{RepoID: "r1", FindingType: "sast", Fingerprint: "fp-pin", SnapshotID: "s1", Category: CategoryReliability, MappingRevision: 1, RuleID: "acme/R1", Producer: "fouine", PackDigest: "p1", ProducerVerified: true},
		{RepoID: "r1", FindingType: "sast", Fingerprint: "fp-unmapped", SnapshotID: "s2", Category: CategoryUnclassified, MappingRevision: 1, RuleID: "acme/NOPE", Producer: "fouine", PackDigest: "p2", ProducerVerified: true},
		{RepoID: "r1", FindingType: "sast", Fingerprint: "fp-spoof", SnapshotID: "s2", Category: CategoryUnclassified, MappingRevision: 1, RuleID: "acme/R2", Producer: "fouine", PackDigest: "p2", ProducerVerified: false},
		{RepoID: "r1", FindingType: "sast", Fingerprint: "fp-ok", SnapshotID: "s2", Category: CategoryUnclassified, MappingRevision: 1, RuleID: "acme/R2", Producer: "fouine", PackDigest: "p2", ProducerVerified: true},
	}
	for _, r := range rows {
		if err := pg.RecordOccurrence(ctx, orgID, r); err != nil {
			t.Fatalf("RecordOccurrence: %v", err)
		}
	}

	resolver := NewCategoryResolver(map[TrustedRuleKey]CategoryMapping{
		{TenantID: orgID, Producer: "fouine", PackDigest: "p2", RuleID: "acme/R2"}: {Category: CategoryPerformance, Revision: 5},
	})

	proc, rem, err := pg.BackfillBatch(ctx, resolver, orgID, 1)
	if err != nil || proc != 1 || rem != 2 {
		t.Fatalf("batch 1 = (%d,%d,%v), want (1,2,nil)", proc, rem, err)
	}
	proc, rem, err = pg.BackfillBatch(ctx, resolver, orgID, 10)
	if err != nil || proc != 2 || rem != 0 {
		t.Fatalf("batch 2 = (%d,%d,%v), want (2,0,nil)", proc, rem, err)
	}

	snap2, err := pg.SnapshotOccurrences(ctx, orgID, "r1", "s2")
	if err != nil || len(snap2) != 3 {
		t.Fatalf("SnapshotOccurrences s2 = (%d, %v)", len(snap2), err)
	}
	for _, o := range snap2 {
		if o.Fingerprint == "fp-spoof" && o.Category != CategoryUnclassified {
			t.Fatalf("unverified spoof promoted to %s", o.Category)
		}
		if o.Fingerprint == "fp-ok" && (o.Category != CategoryPerformance || o.MappingRevision != 5) {
			t.Fatalf("expected fp-ok promoted to performance@5, got %+v", o)
		}
	}

	facets1, err := pg.ComputeSnapshotFacets(ctx, orgID, "r1", "s1")
	if err != nil || facets1[CategoryReliability] != 1 {
		t.Fatalf("expected deduplicated reliability=1 in s1, got %+v err=%v", facets1, err)
	}
	facets2, err := pg.ComputeSnapshotFacets(ctx, orgID, "r1", "s2")
	if err != nil || facets2[CategoryPerformance] != 1 || facets2[CategoryUnclassified] != 2 {
		t.Fatalf("unexpected s2 facets: %+v err=%v", facets2, err)
	}

	// Nil resolver must not panic.
	_, remNil, err := pg.BackfillBatch(ctx, nil, orgID, 5)
	if err != nil || remNil != 2 {
		t.Fatalf("nil resolver backfill = (%d, %v), want (2, nil)", remNil, err)
	}
}

func TestPGCategoryHistoryStore_Latency1000(t *testing.T) {
	dsn := os.Getenv("HIBOU_TEST_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("HIBOU_DATABASE_URL")
	}
	if dsn == "" {
		t.Skip("HIBOU_TEST_DATABASE_URL / HIBOU_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := store.New(dsn)
	if err != nil {
		t.Skipf("database not available: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := store.Migrate(db); err != nil {
		t.Fatalf("store.Migrate: %v", err)
	}

	pg := NewPGCategoryHistoryStore(db)
	orgID := "cat-bench-" + time.Now().Format("20060102150405.000000000")
	const total = 1000
	for i := 0; i < total; i++ {
		if err := pg.RecordOccurrence(ctx, orgID, CategoryOccurrence{
			RepoID:           "r-bench",
			FindingType:      "sast",
			Fingerprint:      "fp-" + time.Duration(i).String(),
			SnapshotID:       "s-bench",
			Category:         CategoryUnclassified,
			MappingRevision:  1,
			RuleID:           "acme/BENCH",
			Producer:         "fouine",
			PackDigest:       "p-bench",
			ProducerVerified: true,
		}); err != nil {
			t.Fatalf("RecordOccurrence %d: %v", i, err)
		}
	}
	resolver := NewCategoryResolver(map[TrustedRuleKey]CategoryMapping{
		{TenantID: orgID, Producer: "fouine", PackDigest: "p-bench", RuleID: "acme/BENCH"}: {
			Category: CategoryMaintainability,
			Revision: 2,
		},
	})

	start := time.Now()
	proc, rem, err := pg.BackfillBatch(ctx, resolver, orgID, total)
	backfillDur := time.Since(start)
	if err != nil || proc != total || rem != 0 {
		t.Fatalf("BackfillBatch = (%d,%d,%v), want (%d,0,nil)", proc, rem, err, total)
	}

	facetStart := time.Now()
	facets, err := pg.ComputeSnapshotFacets(ctx, orgID, "r-bench", "s-bench")
	facetDur := time.Since(facetStart)
	if err != nil || facets[CategoryMaintainability] != total {
		t.Fatalf("ComputeSnapshotFacets = (%+v,%v), want maintainability=%d", facets, err, total)
	}
	t.Logf("1000-row backfill=%s facets=%s", backfillDur, facetDur)
	if backfillDur > 15*time.Second || facetDur > 5*time.Second {
		t.Fatalf("unexpectedly slow category history ops: backfill=%s facets=%s", backfillDur, facetDur)
	}
}

func BenchmarkPGCategoryBackfillAndFacets(b *testing.B) {
	dsn := os.Getenv("HIBOU_TEST_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("HIBOU_DATABASE_URL")
	}
	if dsn == "" {
		b.Skip("HIBOU_TEST_DATABASE_URL / HIBOU_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := store.New(dsn)
	if err != nil {
		b.Fatalf("store.New: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := store.Migrate(db); err != nil {
		b.Fatalf("store.Migrate: %v", err)
	}
	pg := NewPGCategoryHistoryStore(db)
	orgID := "cat-b-" + time.Now().Format("20060102150405.000000000")
	for i := 0; i < 200; i++ {
		_ = pg.RecordOccurrence(ctx, orgID, CategoryOccurrence{
			RepoID: "r-b", FindingType: "sast", Fingerprint: "fp-" + time.Duration(i).String(),
			SnapshotID: "s-b", Category: CategoryReliability, MappingRevision: 1,
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := pg.ComputeSnapshotFacets(ctx, orgID, "r-b", "s-b"); err != nil {
			b.Fatal(err)
		}
	}
}
