package server

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/advisory"
	"github.com/hibouhq/hibou/internal/cache"
	"github.com/hibouhq/hibou/internal/cvefeed"
	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/provider/cvelistv5"
	"github.com/hibouhq/hibou/internal/scanner"
	"github.com/hibouhq/hibou/internal/store"
)

func TestCVEListV5MatchesUndiciWithoutDepsDevAndRefreshesCachedFindings(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	restoreCVEFeedSingletonState(t, srv)
	ctx := context.Background()
	raw, err := os.ReadFile("../cvefeed/testdata/CVE-2026-120474.json")
	if err != nil {
		t.Fatal(err)
	}
	base, err := cvefeed.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"CVE-2026-116592", "CVE-2026-116630", "CVE-2026-120222", "CVE-2026-120415", "CVE-2026-120423", "CVE-2026-120474"}
	records := make([]cvefeed.Projection, 0, len(ids))
	testIDs := make([]string, 0, len(ids))
	for _, id := range ids {
		record := base
		record.ID = "CVE-2099-" + suffixDigits(uuid.NewString()[:8])
		testIDs = append(testIDs, record.ID)
		record.References = nil
		record.Packages = append([]cvefeed.AffectedPackage(nil), base.Packages...)
		record.Packages[0].Ranges = append([]cvefeed.VersionRange(nil), base.Packages[0].Ranges...)
		switch id {
		case "CVE-2026-116592":
			record.Packages[0].Ranges[0].Introduced = "7.30.1"
			record.Packages[0].Ranges[1].Introduced = "8.12.2"
		case "CVE-2026-120423":
			record.Packages[0].Ranges[0].Introduced = "7.15.0"
		}
		records = append(records, record)
	}
	if err := srv.queries.SaveCVERecords(ctx, srv.db, records); err != nil {
		t.Fatal(err)
	}
	if err := srv.queries.MarkCVEPackageIndexReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := srv.queries.EnqueueCVEFeedChanges(ctx, nil, "provider-test-synced"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.queries.RecordCVEPackageFeedFailure(context.Background(), "") })
	repo, err := srv.queries.CreateRepository(ctx, org.ID, nil, "undici", uniqueName(t, "undici"), "github", uniqueName(t, "undici-provider"), "main", "enrolled")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, deletion := range []struct {
			query string
			arg   any
		}{
			{`DELETE FROM repositories WHERE id=$1`, repo.ID},
			{`DELETE FROM advisories WHERE canonical_id=ANY($1::text[])`, pq.Array(testIDs)},
			{`DELETE FROM cve_records WHERE cve_id=ANY($1::text[])`, pq.Array(testIDs)},
		} {
			if _, err := srv.db.ExecContext(context.Background(), deletion.query, deletion.arg); err != nil {
				t.Errorf("cleanup CVE provider fixture: %v", err)
			}
		}
	})
	ref, err := srv.queries.CreateRef(ctx, repo.ID, "main", store.RefTypeBranch, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := srv.queries.CreateSnapshot(ctx, ref.ID, "undici-fixture", store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	document := store.InventoryDocument{}
	for _, pkg := range []struct{ name, version string }{
		{"undici", "7.30.1"}, {"undici", "8.12.3"}, {"undici", "7.30.2"}, {"undici", "8.12.4"}, {"undici-types", "7.30.1"},
	} {
		component, err := srv.queries.UpsertComponent(ctx, "pkg:npm/"+pkg.name+"@"+pkg.version, pkg.name, pkg.version, "npm", nil)
		if err != nil {
			t.Fatal(err)
		}
		document.Rows = append(document.Rows, store.InventoryRow{ComponentID: component.ID})
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snapshot.ID, "sbom:undici.json", nil, nil, document); err != nil {
		t.Fatal(err)
	}
	service := scanner.New(srv.queries, cache.New(srv.queries, cache.Config{}, srv.log),
		advisory.NewIngester(srv.queries, srv.log), nil,
		map[string]provider.AdvisoryProvider{"cvelistv5": cvelistv5.New(srv.queries)}, srv.log)
	scan := func(want int) {
		t.Helper()
		if _, err := service.RunScan(ctx, snapshot.ID, []string{"cvelistv5"}, "user"); err != nil {
			t.Fatal(err)
		}
		findings, total, err := srv.queries.ListVulnerabilitiesBySnapshot(ctx, snapshot.ID,
			store.VulnerabilityListOptions{Statuses: []string{"detected"}, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if total != want {
			t.Fatalf("active findings=%d want=%d", total, want)
		}
		for _, finding := range findings {
			if finding.ComponentName == nil || *finding.ComponentName != "undici" ||
				finding.ComponentVersion == nil || (*finding.ComponentVersion != "7.30.1" && *finding.ComponentVersion != "8.12.3") ||
				finding.ScannerName != "cvelistv5" {
				t.Fatalf("wrong package, fixed version or source matched: %+v", finding)
			}
		}
	}
	scan(12)

	updated := records[len(records)-1]
	updated.Packages[0].Ranges = []cvefeed.VersionRange{
		{Introduced: "7.0.0", Fixed: "7.30.1"}, {Introduced: "8.0.0", Fixed: "8.12.3"},
	}
	if err := srv.queries.SaveCVERecord(ctx, srv.db, updated); err != nil {
		t.Fatal(err)
	}
	scan(10)

	withdrawn := records[1]
	withdrawn.State = cvefeed.StateRejected
	withdrawn.Packages = nil
	if err := srv.queries.SaveCVERecord(ctx, srv.db, withdrawn); err != nil {
		t.Fatal(err)
	}
	scan(8)

	next, err := srv.queries.CreateSnapshot(ctx, ref.ID, "undici-after-feed-failure", store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.queries.ReuseInventorySource(ctx, snapshot.ID, next.ID, "sbom:undici.json", nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.queries.RecordCVEPackageFeedFailure(ctx, "git fetch failed"); err != nil {
		t.Fatal(err)
	}
	scanID, err := service.RunScan(ctx, next.ID, []string{"cvelistv5"}, "system")
	if err == nil {
		t.Fatal("unavailable source reported a successful scan")
	}
	var status string
	if err := srv.db.QueryRowContext(ctx, `SELECT status FROM scans WHERE id=$1`, scanID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("unavailable source was hidden by cached or reused scan: status=%s", status)
	}
}
