package server

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/advisory"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// Scans of one repository ingest the same advisories side by side, and each
// holds the range ids it loaded until it has written its findings. Ingesting
// an unchanged advisory must leave those rows alone.
func TestReingestKeepsAffectedRangeIDs(t *testing.T) {
	srv, _, _, _ := newDiscoveryTestServer(t)
	ctx := context.Background()
	ingester := advisory.NewIngester(srv.queries, srv.log)
	suffix := uuid.NewString()[:8]
	pkg := "leftpad-" + suffix
	cve := "CVE-2099-" + suffixDigits(suffix)

	ingest := func(providerName string, ranges ...advisory.AffectedRange) uuid.UUID {
		t.Helper()
		ids, err := ingester.Ingest(ctx, providerName, []advisory.IngestResult{{
			ProviderID:     cve,
			Title:          "ranges",
			RawData:        json.RawMessage(`{}`),
			AffectedRanges: ranges,
		}})
		if err != nil {
			t.Fatalf("ingest %s: %v", providerName, err)
		}
		return ids[cve]
	}
	// stored maps "source introduced..fixed" to the row ids.
	stored := func() map[string][]uuid.UUID {
		t.Helper()
		ranges, err := srv.queries.ListAffectedRangesByPackage(ctx, dbgen.ListAffectedRangesByPackageParams{Ecosystem: "npm", PackageName: pkg})
		if err != nil {
			t.Fatalf("ListAffectedRangesByPackage: %v", err)
		}
		out := map[string][]uuid.UUID{}
		for _, r := range ranges {
			key := r.Source + " " + r.Introduced + ".." + r.Fixed
			out[key] = append(out[key], r.ID)
		}
		return out
	}
	one := func(rows map[string][]uuid.UUID, key string) uuid.UUID {
		t.Helper()
		if len(rows[key]) != 1 {
			t.Fatalf("%q has %d rows, want 1 (all: %v)", key, len(rows[key]), rows)
		}
		return rows[key][0]
	}

	v1 := advisory.AffectedRange{Ecosystem: "npm", PackageName: pkg, Introduced: "1.0.0", Fixed: "1.0.5"}
	v2 := advisory.AffectedRange{Ecosystem: "npm", PackageName: pkg, Introduced: "2.0.0", Fixed: "2.0.3"}
	v3 := advisory.AffectedRange{Ecosystem: "npm", PackageName: pkg, Introduced: "3.0.0", Fixed: "3.1.0"}
	advisoryID := ingest("osv", v1, v2)
	t.Cleanup(func() {
		_, _ = srv.db.ExecContext(context.Background(), `DELETE FROM advisories WHERE id = $1`, advisoryID)
	})
	ingest("trivy", v1)
	before := stored()

	// The same answer again, as every scan of the repository sends it.
	ingest("osv", v1, v2)
	after := stored()
	for _, key := range []string{"osv 1.0.0..1.0.5", "osv 2.0.0..2.0.3", "trivy 1.0.0..1.0.5"} {
		if one(after, key) != one(before, key) {
			t.Errorf("%q: row %s after an unchanged ingest, want %s", key, one(after, key), one(before, key))
		}
	}

	// sideBySide runs eight ingests of the same answer at once.
	sideBySide := func(ranges ...advisory.AffectedRange) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := ingester.Ingest(ctx, "osv", []advisory.IngestResult{{
					ProviderID: cve, Title: "ranges", RawData: json.RawMessage(`{}`),
					AffectedRanges: ranges,
				}})
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent ingest: %v", err)
			}
		}
	}

	sideBySide(v1, v2)
	after = stored()
	if len(after) != 3 {
		t.Fatalf("ranges after concurrent ingests: %v, want the 3 stored before", after)
	}
	for _, key := range []string{"osv 1.0.0..1.0.5", "osv 2.0.0..2.0.3", "trivy 1.0.0..1.0.5"} {
		if one(after, key) != one(before, key) {
			t.Errorf("%q: row %s after concurrent ingests, want %s", key, one(after, key), one(before, key))
		}
	}

	// A changed answer, side by side too: v2 goes, v3 comes once, v1 and the
	// other provider's row stay.
	sideBySide(v1, v3)
	after = stored()
	if len(after) != 3 {
		t.Fatalf("ranges after the change: %v, want osv v1, osv v3 and trivy v1", after)
	}
	if one(after, "osv 1.0.0..1.0.5") != one(before, "osv 1.0.0..1.0.5") {
		t.Errorf("the unchanged osv range got a new row")
	}
	if one(after, "trivy 1.0.0..1.0.5") != one(before, "trivy 1.0.0..1.0.5") {
		t.Errorf("the other provider's range got a new row")
	}
	one(after, "osv 3.0.0..3.1.0")
}

// Hold both a committed reference and IDs read before concurrent writes.
// A replacement would silently clear the former and break the next insert.
func TestPartialRangeConcurrentReferences(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	ctx := t.Context()
	pkg := uniqueName(t, "ranges")
	repo := createRepository(t, srv, org, repoSeed{name: pkg, slug: pkg, provider: "github", providerID: "acme/" + pkg, defaultBranch: "main"})
	ingester := advisory.NewIngester(srv.queries, srv.log)
	record := "CVE-2099-" + suffixDigits(uuid.NewString()[:8])
	write := func(version string) (uuid.UUID, error) {
		ids, err := ingester.Ingest(ctx, "trivy", []advisory.IngestResult{{
			ProviderID: record, Title: "ranges", RawData: json.RawMessage(`{}`),
			AffectedRanges: []advisory.AffectedRange{{Ecosystem: "npm", PackageName: pkg, Introduced: version, Fixed: "2.0.0"}},
		}})
		return ids[record], err
	}
	versions := []string{"1.2.3", "1.2.2", "1.1.5"}
	advisoryID, err := write(versions[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = srv.db.Exec(`DELETE FROM findings WHERE repo_id=$1`, repo.ID)
		_, _ = srv.db.Exec(`DELETE FROM advisories WHERE id=$1`, advisoryID)
	})
	insert := func(id uuid.UUID) error {
		_, err := srv.db.ExecContext(ctx, `INSERT INTO findings(org_id,repo_id,type,fingerprint,severity,advisory_id,affected_range_id)
 VALUES($1,$2,'dependency',$3,'info',$4,$5)`, org.ID, repo.ID, uuid.NewString(), advisoryID, id)
		return err
	}
	held := map[string]uuid.UUID{}
	for i, v := range versions {
		if i > 0 {
			if _, err := write(v); err != nil {
				t.Fatal(err)
			}
		}
		var id uuid.UUID
		if err := srv.db.QueryRowContext(ctx, `SELECT id FROM affected_ranges WHERE advisory_id=$1 AND source='trivy' AND introduced=$2`, advisoryID, v).Scan(&id); err != nil {
			t.Fatal(err)
		}
		held[v] = id
		if err := insert(id); err != nil {
			t.Fatal(err)
		}
	}

	start := make(chan struct{})
	errs := make(chan error, 6)
	for _, i := range []int{0, 0, 0, 1, 1, 2} {
		go func() {
			<-start
			_, err := write(versions[i])
			errs <- err
		}()
	}
	close(start)
	for range 6 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	for v, id := range held {
		if err := insert(id); err != nil {
			t.Errorf("insert with held ID for %s: %v", v, err)
		}
	}
	var linked, rows int
	if err := srv.db.QueryRowContext(ctx, `SELECT count(f.affected_range_id), (SELECT count(*) FROM affected_ranges WHERE advisory_id=$1 AND source='trivy')
 FROM findings f WHERE f.advisory_id=$1 AND f.repo_id=$2`, advisoryID, repo.ID).Scan(&linked, &rows); err != nil {
		t.Fatal(err)
	}
	if linked != 6 || rows != 3 {
		t.Fatalf("got %d links and %d ranges, want 6 and 3", linked, rows)
	}
}
