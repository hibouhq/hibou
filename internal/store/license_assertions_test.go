package store

import (
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestLicenseAssertionsLifecycle(t *testing.T) {
	db, q := openInventoryTestDB(t)
	ctx := t.Context()
	first := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	other := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	a, err := q.db.GetSnapshotByID(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := q.db.GetSnapshotByID(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	next, err := q.CreateSnapshot(ctx, a.RefID, "reuse", SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	component, err := q.UpsertComponent(ctx, "pkg:npm/assertions@1", "assertions", "1", "npm", []string{"legacy"})
	if err != nil {
		t.Fatal(err)
	}
	const label = "sbom:assertions.json"
	doc := InventoryDocument{Rows: []InventoryRow{{ComponentID: component.ID}}}
	claim := func(id string) InventoryLicenseAssertion {
		return InventoryLicenseAssertion{ComponentID: component.ID, SourceKind: "cyclonedx", Occurrence: "one", Relationship: "unspecified", Raw: []string{" " + id + " "}, Licenses: []string{id}}
	}
	ingest := func(snapshot uuid.UUID, claims ...InventoryLicenseAssertion) InventorySource {
		t.Helper()
		doc.LicenseAssertions = claims
		if n, err := q.IngestInventorySource(ctx, snapshot, label, nil, nil, doc); err != nil || n != 1 {
			t.Fatalf("ingest %d %v", n, err)
		}
		sources, err := q.ListInventorySources(ctx, snapshot)
		if err != nil || len(sources) != 1 {
			t.Fatalf("sources %+v %v", sources, err)
		}
		return sources[0]
	}
	check := func(org, snapshot uuid.UUID, want ...string) {
		t.Helper()
		rows, err := q.ListSourceLicenseAssertions(ctx, org, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, row := range rows {
			if row.ComponentID != component.ID || row.Label != label || len(row.Licenses) != 1 || !slices.Equal(row.Raw, []string{" " + row.Licenses[0] + " "}) {
				t.Fatalf("row %+v", row)
			}
			ids = append(ids, row.Licenses[0])
		}
		slices.Sort(ids)
		if !slices.Equal(ids, want) {
			t.Fatalf("got %v, want %v", ids, want)
		}
	}
	mit, isc := claim("MIT"), claim("ISC")
	one := ingest(first, mit, isc, mit)
	two := ingest(first, isc, mit)
	foreign := ingest(other, mit, isc)
	if *one.LicenseSetID != *two.LicenseSetID || *one.LicenseSetID == *foreign.LicenseSetID {
		t.Fatal("incorrect assertion deduplication")
	}
	foreign = ingest(other, claim("Apache-2.0"))
	check(a.OrgID, first, "ISC", "MIT")
	check(b.OrgID, other, "Apache-2.0")
	check(b.OrgID, first)
	if _, err := db.ExecContext(ctx, "UPDATE inventory_sources SET license_set_id=$1 WHERE id=$2", foreign.LicenseSetID, one.ID); err == nil {
		t.Fatal("accepted foreign license set")
	}
	if _, err := q.ReuseInventorySource(ctx, first, other, label, nil); err == nil {
		t.Fatal("accepted foreign source")
	}
	check(b.OrgID, other, "Apache-2.0")
	bad := mit
	bad.ComponentID = uuid.New()
	doc.LicenseAssertions = []InventoryLicenseAssertion{bad}
	if _, err := q.IngestInventorySource(ctx, first, label, nil, nil, doc); err == nil {
		t.Fatal("accepted claim outside inventory")
	}
	check(a.OrgID, first, "ISC", "MIT")
	empty := ingest(first)
	if empty.LicenseSetID != nil || *empty.SetID != *one.SetID {
		t.Fatal("empty replacement changed inventory or kept assertions")
	}
	check(a.OrgID, first)
	ingest(first, mit)
	artifact, err := q.CreateSnapshotArtifact(ctx, CreateSnapshotArtifactParams{SnapshotID: first, Kind: "sbom", ObjectKey: uuid.NewString(), Filename: "assertions.json"})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AttachInventorySource(ctx, first, label, nil, &artifact.ID, nil); err != nil {
		t.Fatal(err)
	}
	check(a.OrgID, first, "MIT")
	if _, err := q.ReuseInventorySource(ctx, first, next.ID, label, nil); err != nil {
		t.Fatal(err)
	}
	check(a.OrgID, next.ID, "MIT")
	if _, err := db.ExecContext(ctx, "UPDATE license_assertion_sets SET created_at=now()-interval '2 hours' WHERE org_id=$1", a.OrgID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CollectInventorySets(ctx, 100); err != nil {
		t.Fatal(err)
	}
	var orphan bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM license_assertion_sets WHERE id=$1)", one.LicenseSetID).Scan(&orphan); err != nil || orphan {
		t.Fatalf("orphan retained %v %v", orphan, err)
	}
	check(a.OrgID, next.ID, "MIT")
	if _, err := q.RevokeSnapshotArtifact(ctx, artifact.ID, nil, "retracted"); err != nil {
		t.Fatal(err)
	}
	check(a.OrgID, first)
	check(a.OrgID, next.ID)
	if _, err := q.ReuseInventorySource(ctx, first, next.ID, label, nil); err == nil {
		t.Fatal("reused revoked source")
	}
	replacement, err := q.CreateSnapshotArtifact(ctx, CreateSnapshotArtifactParams{SnapshotID: first, Kind: "sbom", ObjectKey: uuid.NewString(), Filename: "new.json"})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AttachInventorySource(ctx, first, label, nil, &replacement.ID, nil); err != nil {
		t.Fatal(err)
	}
	check(a.OrgID, first)
	check(a.OrgID, next.ID)
	if _, err := db.ExecContext(ctx, "DELETE FROM snapshot_artifacts WHERE id=$1", artifact.ID); err != nil {
		t.Fatal(err)
	}
	if err := q.AttachInventorySource(ctx, next.ID, label, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	check(a.OrgID, next.ID)
	if err := q.DeleteOrganization(ctx, a.OrgID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM license_assertion_sets WHERE org_id=$1", a.OrgID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("orphaned assertions %d %v", count, err)
	}
	check(b.OrgID, other, "Apache-2.0")
}

func TestLicenseAssertionsConcurrentIngest(t *testing.T) {
	_, q := openInventoryTestDB(t)
	ctx := t.Context()
	first := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	a, err := q.db.GetSnapshotByID(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	second, err := q.CreateSnapshot(ctx, a.RefID, "concurrent", SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	c, err := q.UpsertComponent(ctx, "pkg:npm/concurrent@1", "concurrent", "1", "npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := InventoryDocument{Rows: []InventoryRow{{ComponentID: c.ID}}}
	for i := 0; i <= inventoryStageBatch; i++ {
		doc.LicenseAssertions = append(doc.LicenseAssertions, InventoryLicenseAssertion{
			ComponentID: c.ID, Occurrence: uuid.NewString(), SourceKind: "cyclonedx", Relationship: "expression", Raw: []string{"MIT"}, Licenses: []string{"MIT"},
		})
	}
	ids := []uuid.UUID{first, second.ID}
	start := make(chan struct{})
	done := make(chan error, len(ids))
	for _, id := range ids {
		go func() {
			<-start
			_, err := q.IngestInventorySource(ctx, id, "sbom:test", nil, nil, doc)
			done <- err
		}()
	}
	close(start)
	for range ids {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	var setID int64
	for _, id := range ids {
		sources, err := q.ListInventorySources(ctx, id)
		if err != nil || len(sources) != 1 || sources[0].LicenseSetID == nil {
			t.Fatalf("sources %+v %v", sources, err)
		}
		if setID != 0 && setID != *sources[0].LicenseSetID {
			t.Fatal("different assertion sets")
		}
		setID = *sources[0].LicenseSetID
		rows, err := q.ListSourceLicenseAssertions(ctx, a.OrgID, id)
		if err != nil || len(rows) != len(doc.LicenseAssertions) {
			t.Fatalf("incomplete set %d %v", len(rows), err)
		}
	}
}
