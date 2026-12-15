package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/epss"
	"github.com/hibouhq/hibou/internal/filterquery"
	"github.com/hibouhq/hibou/internal/kev"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// No-op upserts on advisories, snapshot_findings, and ratings must not rewrite
// physical heap tuples (ctid stays unchanged) so repeated refreshes do not
// bloat the tables or evict shared buffers.
func TestNoOpUpsertsDoNotRewriteTuples(t *testing.T) {
	db, queries := openInventoryTestDB(t)
	ctx := context.Background()

	ctid := func(query string, args ...any) string {
		t.Helper()
		var loc string
		if err := db.QueryRowContext(ctx, query, args...).Scan(&loc); err != nil {
			t.Fatalf("ctid (%s): %v", query, err)
		}
		return loc
	}

	// 1. UpsertAdvisory and SetAdvisoryRating skip no-op updates.
	canonical := "CVE-2099-" + uuid.NewString()[:8]
	advParams := dbgen.UpsertAdvisoryParams{
		CanonicalID: canonical,
		Title:       "unchanged title",
		Description: "unchanged description",
	}
	adv1, err := queries.UpsertAdvisory(ctx, advParams)
	if err != nil {
		t.Fatalf("UpsertAdvisory(1): %v", err)
	}
	advCtid1 := ctid(`SELECT ctid::text FROM advisories WHERE id = $1`, adv1.ID)

	adv2, err := queries.UpsertAdvisory(ctx, advParams)
	if err != nil {
		t.Fatalf("UpsertAdvisory(2): %v", err)
	}
	if adv2.ID != adv1.ID {
		t.Fatalf("UpsertAdvisory(2) id = %s, want %s", adv2.ID, adv1.ID)
	}
	if got := ctid(`SELECT ctid::text FROM advisories WHERE id = $1`, adv1.ID); got != advCtid1 {
		t.Errorf("no-op UpsertAdvisory rewrote tuple: ctid %s -> %s", advCtid1, got)
	}

	// Changing a field still updates the row.
	advParams.Title = "updated title"
	adv3, err := queries.UpsertAdvisory(ctx, advParams)
	if err != nil || adv3.Title != "updated title" {
		t.Fatalf("UpsertAdvisory(3) = %+v, %v", adv3, err)
	}

	ratingParams := dbgen.SetAdvisoryRatingParams{
		AdvisoryID:  adv1.ID,
		Severity:    dbgen.SeverityLevelHigh,
		CvssScore:   sql.NullString{String: "7.50", Valid: true},
		CvssVersion: dbgen.NullCvssVersion{CvssVersion: dbgen.CvssVersionV31, Valid: true},
		CvssVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		RatedBy:     "osv",
	}
	if _, err := queries.SetAdvisoryRating(ctx, ratingParams); err != nil {
		t.Fatalf("SetAdvisoryRating(1): %v", err)
	}
	ratedCtid := ctid(`SELECT ctid::text FROM advisories WHERE id = $1`, adv1.ID)
	rated2, err := queries.SetAdvisoryRating(ctx, ratingParams)
	if err != nil || rated2.ID != adv1.ID || rated2.Severity != dbgen.SeverityLevelHigh {
		t.Fatalf("SetAdvisoryRating(2) = %+v, %v", rated2, err)
	}
	if got := ctid(`SELECT ctid::text FROM advisories WHERE id = $1`, adv1.ID); got != ratedCtid {
		t.Errorf("no-op SetAdvisoryRating rewrote tuple: ctid %s -> %s", ratedCtid, got)
	}

	// 2. CreateVulnerability skips no-op updates on snapshot_findings.
	snap1 := createSnapshotForStatusTest(t, ctx, queries, SnapshotStatusComplete)
	row1, err := queries.db.GetSnapshotByID(ctx, snap1)
	if err != nil {
		t.Fatal(err)
	}
	snap2, err := queries.CreateSnapshot(ctx, row1.RefID, uniqueStoreTestName(t, "c2"), SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	fp := uniqueStoreTestName(t, "dep-fp")
	depParams := dbgen.CreateVulnerabilityParams{
		Type:                   "dependency",
		SnapshotID:             snap1,
		Title:                  "dep issue",
		PrimaryIdentifierKind:  "cve",
		PrimaryIdentifierValue: canonical,
		OriginalSeverity:       dbgen.SeverityLevelHigh,
		Severity:               dbgen.SeverityLevelHigh,
		CvssScore:              sql.NullString{String: "7.50", Valid: true},
		Status:                 "detected",
		ScannerName:            "osv",
		Fingerprint:            fp,
		AdvisoryID:             uuid.NullUUID{UUID: adv1.ID, Valid: true},
	}
	v1, err := queries.CreateVulnerability(ctx, depParams)
	if err != nil {
		t.Fatalf("CreateVulnerability(1): %v", err)
	}
	fid1 := v1.ID
	sfCtid1 := ctid(`SELECT ctid::text FROM snapshot_findings WHERE snapshot_id = $1 AND finding_id = $2`, snap1, fid1)

	v2, err := queries.CreateVulnerability(ctx, depParams)
	if err != nil || v2.ID != fid1 {
		t.Fatalf("CreateVulnerability(2) = %+v, %v; want id %s", v2, err, fid1)
	}
	if got := ctid(`SELECT ctid::text FROM snapshot_findings WHERE snapshot_id = $1 AND finding_id = $2`, snap1, fid1); got != sfCtid1 {
		t.Errorf("no-op CreateVulnerability rewrote snapshot_findings tuple: ctid %s -> %s", sfCtid1, got)
	}

	// 3. CopyMatchedVulnerabilities skips no-op updates on repeated reuse and still returns the rows.
	copied1, err := queries.CopyMatchedVulnerabilities(ctx, snap1, snap2.ID)
	if err != nil || len(copied1) != 1 || copied1[0].ID != fid1 {
		t.Fatalf("CopyMatchedVulnerabilities(1) = %+v, %v", copied1, err)
	}
	sf2Ctid := ctid(`SELECT ctid::text FROM snapshot_findings WHERE snapshot_id = $1 AND finding_id = $2`, snap2.ID, fid1)

	copied2, err := queries.CopyMatchedVulnerabilities(ctx, snap1, snap2.ID)
	if err != nil || len(copied2) != 1 || copied2[0].ID != fid1 {
		t.Fatalf("CopyMatchedVulnerabilities(2) = %+v, %v", copied2, err)
	}
	if got := ctid(`SELECT ctid::text FROM snapshot_findings WHERE snapshot_id = $1 AND finding_id = $2`, snap2.ID, fid1); got != sf2Ctid {
		t.Errorf("no-op CopyMatchedVulnerabilities rewrote snapshot_findings tuple: ctid %s -> %s", sf2Ctid, got)
	}

	// 4. SetFindingRating skips unchanged rows on findings and snapshot_findings.
	frParams := dbgen.SetFindingRatingParams{
		ID:          fid1,
		Severity:    dbgen.SeverityLevelCritical,
		CvssScore:   sql.NullString{String: "9.80", Valid: true},
		CvssVersion: dbgen.NullCvssVersion{CvssVersion: dbgen.CvssVersionV31, Valid: true},
		CvssVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		RatedBy:     "osv",
	}
	if err := queries.SetFindingRating(ctx, frParams); err != nil {
		t.Fatalf("SetFindingRating(1): %v", err)
	}
	fRatedCtid := ctid(`SELECT ctid::text FROM findings WHERE id = $1`, fid1)
	sfRatedCtid := ctid(`SELECT ctid::text FROM snapshot_findings WHERE snapshot_id = $1 AND finding_id = $2`, snap1, fid1)

	if err := queries.SetFindingRating(ctx, frParams); err != nil {
		t.Fatalf("SetFindingRating(2): %v", err)
	}
	if got := ctid(`SELECT ctid::text FROM findings WHERE id = $1`, fid1); got != fRatedCtid {
		t.Errorf("no-op SetFindingRating rewrote findings tuple: ctid %s -> %s", fRatedCtid, got)
	}
	if got := ctid(`SELECT ctid::text FROM snapshot_findings WHERE snapshot_id = $1 AND finding_id = $2`, snap1, fid1); got != sfRatedCtid {
		t.Errorf("no-op SetFindingRating rewrote snapshot_findings tuple: ctid %s -> %s", sfRatedCtid, got)
	}
}

// ReplaceEPSS applies a diff from a staging table: unchanged CVEs keep their
// physical tuple (ctid), updated CVEs take the new score, retired CVEs are
// deleted, and new CVEs are inserted.
func TestReplaceEPSSIncremental(t *testing.T) {
	db := openStoreTestDB(t, "epss incremental replace")
	queries := NewQueries(db)
	ctx := context.Background()

	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM epss_scores`)
		_, _ = db.ExecContext(ctx, `DELETE FROM epss_catalog`)
	})
	_, _ = db.ExecContext(ctx, `DELETE FROM epss_scores`)
	_, _ = db.ExecContext(ctx, `DELETE FROM epss_catalog`)

	day1 := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)

	res1, err := queries.ReplaceEPSS(ctx, db, epss.Catalog{
		ModelVersion: "v2025.03.14",
		ScoreDate:    day1,
		Scores: []epss.Score{
			{CVEID: "CVE-2099-0001", Score: 0.12345, Percentile: 0.54321},
			{CVEID: "CVE-2099-0002", Score: 0.20000, Percentile: 0.60000},
			{CVEID: "CVE-2099-0003", Score: 0.30000, Percentile: 0.70000},
		},
	})
	if err != nil || !res1.Replaced || res1.Rows != 3 {
		t.Fatalf("ReplaceEPSS(day1) = %+v, %v", res1, err)
	}

	var unchangedCtid string
	if err := db.QueryRowContext(ctx, `SELECT ctid::text FROM epss_scores WHERE cve_id = 'CVE-2099-0001'`).Scan(&unchangedCtid); err != nil {
		t.Fatalf("ctid day1: %v", err)
	}

	// Day 2: 0001 unchanged, 0002 updated, 0003 removed, 0004 added.
	res2, err := queries.ReplaceEPSS(ctx, db, epss.Catalog{
		ModelVersion: "v2025.03.14",
		ScoreDate:    day2,
		Scores: []epss.Score{
			{CVEID: "CVE-2099-0001", Score: 0.12345, Percentile: 0.54321},
			{CVEID: "CVE-2099-0002", Score: 0.85000, Percentile: 0.99000},
			{CVEID: "CVE-2099-0004", Score: 0.05000, Percentile: 0.25000},
		},
	})
	if err != nil || !res2.Replaced || res2.Rows != 3 {
		t.Fatalf("ReplaceEPSS(day2) = %+v, %v", res2, err)
	}

	var gotCtid string
	if err := db.QueryRowContext(ctx, `SELECT ctid::text FROM epss_scores WHERE cve_id = 'CVE-2099-0001'`).Scan(&gotCtid); err != nil {
		t.Fatalf("ctid day2: %v", err)
	}
	if gotCtid != unchangedCtid {
		t.Errorf("unchanged EPSS row was rewritten: ctid %s -> %s", unchangedCtid, gotCtid)
	}

	var score2 string
	if err := db.QueryRowContext(ctx, `SELECT score::text FROM epss_scores WHERE cve_id = 'CVE-2099-0002'`).Scan(&score2); err != nil || score2 != "0.85000" {
		t.Errorf("updated EPSS score = %q, %v; want 0.85000", score2, err)
	}
	var countRemoved int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM epss_scores WHERE cve_id = 'CVE-2099-0003'`).Scan(&countRemoved); err != nil || countRemoved != 0 {
		t.Errorf("removed EPSS row still present: count=%d err=%v", countRemoved, err)
	}
	var score4 string
	if err := db.QueryRowContext(ctx, `SELECT score::text FROM epss_scores WHERE cve_id = 'CVE-2099-0004'`).Scan(&score4); err != nil || score4 != "0.05000" {
		t.Errorf("added EPSS score = %q, %v; want 0.05000", score4, err)
	}

	// Re-sending the same score date is a no-op.
	resRepeat, err := queries.ReplaceEPSS(ctx, db, epss.Catalog{ModelVersion: "v2025.03.14", ScoreDate: day2})
	if err != nil || resRepeat.Replaced {
		t.Fatalf("same-day ReplaceEPSS = %+v, %v; want Replaced=false", resRepeat, err)
	}
}

// ListRepositoryVulnerabilitiesForSweep evaluates finding-level rules once per
// repository finding before joining snapshot_findings, and handles both
// finding-level and snapshot-level rules plus three-valued NOT exploited logic
// when advisory_id is NULL.
func TestListRepositoryVulnerabilitiesForSweep(t *testing.T) {
	db, queries := openInventoryTestDB(t)
	ctx := context.Background()

	snap1 := createSnapshotForStatusTest(t, ctx, queries, SnapshotStatusComplete)
	snap1Row, err := queries.db.GetSnapshotByID(ctx, snap1)
	if err != nil {
		t.Fatal(err)
	}
	snap2, err := queries.CreateSnapshot(ctx, snap1Row.RefID, uniqueStoreTestName(t, "c2"), SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	// Separate repository to verify repo scoping.
	otherSnap := createSnapshotForStatusTest(t, ctx, queries, SnapshotStatusComplete)

	kevCVE := fmt.Sprintf("CVE-2099-%010d", uuid.New().ID())
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM kev_entries WHERE cve_id = $1`, kevCVE)
		_, _ = db.ExecContext(ctx, `DELETE FROM advisories WHERE canonical_id = $1`, "GHSA-sweep-"+kevCVE)
	})
	if _, err := queries.ReplaceKEVSource(ctx, db, "cisa-sweep-"+uuid.NewString()[:6], []kev.Entry{{CVEID: kevCVE}}, 0); err != nil {
		t.Fatalf("ReplaceKEVSource: %v", err)
	}
	aliasedAdv, err := upsertRatedAdvisory(ctx, queries, dbgen.UpsertAdvisoryParams{
		CanonicalID: "GHSA-sweep-" + kevCVE, Title: "aliased kev",
	}, dbgen.SetAdvisoryRatingParams{Severity: dbgen.SeverityLevelHigh})
	if err != nil {
		t.Fatal(err)
	}
	if err := queries.UpsertAdvisoryAlias(ctx, dbgen.UpsertAdvisoryAliasParams{AdvisoryID: aliasedAdv.ID, Alias: kevCVE}); err != nil {
		t.Fatal(err)
	}

	// Exploited via advisory alias on both snapshots, but resolved on snap1.
	fpKev := uniqueStoreTestName(t, "kev")
	kevVuln, err := queries.CreateVulnerability(ctx, dbgen.CreateVulnerabilityParams{
		Type: "dependency", SnapshotID: snap1, Title: "kev finding",
		PrimaryIdentifierKind: "ghsa", PrimaryIdentifierValue: "GHSA-sweep-" + kevCVE,
		OriginalSeverity: dbgen.SeverityLevelHigh, Severity: dbgen.SeverityLevelHigh,
		Status: "detected", ScannerName: "osv", Fingerprint: fpKev,
		AdvisoryID: uuid.NullUUID{UUID: aliasedAdv.ID, Valid: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queries.CreateVulnerability(ctx, dbgen.CreateVulnerabilityParams{
		Type: "dependency", SnapshotID: snap2.ID, Title: "kev finding",
		PrimaryIdentifierKind: "ghsa", PrimaryIdentifierValue: "GHSA-sweep-" + kevCVE,
		OriginalSeverity: dbgen.SeverityLevelHigh, Severity: dbgen.SeverityLevelHigh,
		Status: "detected", ScannerName: "osv", Fingerprint: fpKev,
		AdvisoryID: uuid.NullUUID{UUID: aliasedAdv.ID, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	// Mark stale (resolved) on snap1 only.
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_findings SET resolved_at = now() WHERE snapshot_id = $1 AND finding_id = $2`, snap1, kevVuln.ID); err != nil {
		t.Fatal(err)
	}

	// Non-exploited dependency with NULL advisory_id (checks NOT exploited three-valued logic).
	fpPlainDep := uniqueStoreTestName(t, "plain-dep")
	if _, err := queries.CreateVulnerability(ctx, dbgen.CreateVulnerabilityParams{
		Type: "dependency", SnapshotID: snap2.ID, Title: "plain dep",
		PrimaryIdentifierKind: "cve", PrimaryIdentifierValue: "CVE-2099-00000",
		OriginalSeverity: dbgen.SeverityLevelCritical, Severity: dbgen.SeverityLevelCritical,
		Status: "detected", ScannerName: "osv", Fingerprint: fpPlainDep,
	}); err != nil {
		t.Fatal(err)
	}

	// Exploited finding in another repository must never be returned.
	if _, err := queries.CreateVulnerability(ctx, dbgen.CreateVulnerabilityParams{
		Type: "dependency", SnapshotID: otherSnap, Title: "other repo kev",
		PrimaryIdentifierKind: "cve", PrimaryIdentifierValue: kevCVE,
		OriginalSeverity: dbgen.SeverityLevelHigh, Severity: dbgen.SeverityLevelHigh,
		Status: "detected", ScannerName: "osv", Fingerprint: uniqueStoreTestName(t, "other-kev"),
	}); err != nil {
		t.Fatal(err)
	}

	runSweep := func(query string) []Vulnerability {
		t.Helper()
		node, err := filterquery.Parse(query)
		if err != nil {
			t.Fatalf("Parse(%q): %v", query, err)
		}
		compiled, err := filterquery.ToSQL(node, 3)
		if err != nil {
			t.Fatalf("ToSQL(%q): %v", query, err)
		}
		rows, err := queries.ListRepositoryVulnerabilitiesForSweep(ctx, snap1Row.RepoID, []uuid.UUID{snap1, snap2.ID, otherSnap}, compiled.Where, compiled.Params, filterquery.IsFindingLevelOnly(node), 50)
		if err != nil {
			t.Fatalf("ListRepositoryVulnerabilitiesForSweep(%q): %v", query, err)
		}
		return rows
	}

	// Finding-level rule: exploited:true returns only the open snap2 row of this repo.
	kevRows := runSweep("exploited:true")
	if len(kevRows) != 1 || kevRows[0].Fingerprint != fpKev || kevRows[0].SnapshotID != snap2.ID {
		t.Errorf("exploited:true = %+v, want only fpKev on snap2", kevRows)
	}

	// Three-valued logic check: exploited:false must keep the dependency with NULL advisory_id.
	nonKevRows := runSweep("exploited:false")
	if len(nonKevRows) != 1 || nonKevRows[0].Fingerprint != fpPlainDep {
		t.Errorf("exploited:false = %+v, want fpPlainDep (advisory_id IS NULL)", nonKevRows)
	}

	// Snapshot-level rule: severity:critical takes the non-finding-only path.
	critRows := runSweep("severity:critical")
	if len(critRows) != 1 || critRows[0].Fingerprint != fpPlainDep {
		t.Errorf("severity:critical = %+v, want fpPlainDep", critRows)
	}
}

func TestKEVUpperIndexesExist(t *testing.T) {
	db := openStoreTestDB(t, "kev upper expression indexes")
	ctx := context.Background()
	for _, indexName := range []string{
		"advisories_canonical_id_upper_idx",
		"advisory_aliases_alias_upper_idx",
	} {
		var exists bool
		if err := db.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1)`,
			indexName,
		).Scan(&exists); err != nil {
			t.Fatalf("check index %s: %v", indexName, err)
		}
		if !exists {
			t.Errorf("expected migration 00089 index %s to exist", indexName)
		}
	}
}
